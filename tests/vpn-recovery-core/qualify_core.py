#!/usr/bin/env python3
"""Exercise the shared core in a disposable standard hosted runner only."""
import hashlib,json,os,pathlib,signal,socket,subprocess,sys,tempfile,time,uuid
import recovery_core as core
P=pathlib.Path
HERE=P(__file__).resolve().parent
def run(*a,**k): return core.run(*a,**k)
def ns(name,*a,**k): return run("ip","netns","exec",name,*a,**k)
def profile(n,pdir,mode):
    cfg={"mode":"lab","unit":n,"namespace":n,"table":"lab_host","iface":"lo","ip":"127.0.0.2","source":"127.0.0.3","grant":12,"runtime":30,"timer":40,"kill_stage":mode,"persistent_file":str(pdir/"persist"),"identity_file":str(pdir/"identity"),"identity":"synthetic-backend"}
    (pdir/"persist").write_text("synthetic persistent state\n"); (pdir/"identity").write_text(cfg["identity"])
    cfg.update(ruleset=core.digest(ns(n,"nft","-s","list","ruleset").stdout),base=core.digest(ns(n,"nft","-s","list","table","inet","lab_host").stdout),persist=hashlib.sha256((pdir/"persist").read_bytes()).hexdigest())
    file=pdir/"profile.json"; file.write_text(json.dumps(cfg)); file.chmod(0o600); return file,cfg
def scenario(mode):
    n="vpn-recovery-8443-"+uuid.uuid4().hex[:12]; d=P("/run")/n
    with tempfile.TemporaryDirectory(prefix="vr-profile-") as temp:
        pdir=P(temp); worker=None; made=False; success=False
        try:
            run("ip","netns","add",n); made=True
            ns(n,"ip","link","set","lo","up")
            ns(n,"nft","-f","-",data="""table inet lab_host {
 chain input {
  type filter hook input priority filter; policy accept;
  ct state established,related accept
  tcp dport { 22, 443 } accept
  tcp dport 8443 drop
 }
}
""")
            file,cfg=profile(n,pdir,mode)
            def probe(m): ns(n,sys.executable,"-I",str(HERE.parent/"vpn-recovery-lab"/"lab.py"),"client",m,timeout=25)
            backend="vr-fixture-"+n.rsplit("-",1)[-1]
            run("systemd-run","--quiet","--unit="+backend,"-p","NetworkNamespacePath=/run/netns/"+n,"-p","RuntimeMaxSec=120s",sys.executable,"-I",str(HERE.parent/"vpn-recovery-lab"/"lab.py"),"backend")
            core.wait(lambda:bool(ns(n,"ss","-H","-lnt","sport = :443").stdout.strip()),4)
            probe("closed")
            command=("ip","netns","exec",n,sys.executable,"-I",str(HERE/"recovery_core.py"))
            # -I ignores script directory imports; driver itself is invoked without -I.
            ns(n,sys.executable,"-I",str(HERE/"recovery_core.py"),"check",str(file))
            # Real occupied transient unit must reject, with no runtime directory created.
            collision=n+"-collision"
            run("systemd-run","--quiet","--unit="+collision,"/usr/bin/sleep","30")
            try:
                bad=ns(n,sys.executable,"-I",str(HERE/"recovery_core.py"),"check",str(file),check=False)
                core.require(bad.returncode!=0 and "unit collision" in bad.stderr and not d.exists(),"collision not rejected")
            finally: run("systemctl","stop",collision+".service")
            core.wait(lambda:not run("systemctl","list-units","--all","--plain","--no-legend",collision+".service").stdout.strip(),5)
            print("UNIT COLLISION NEGATIVE PASS",mode,flush=True)
            (pdir/"persist").write_text("drift")
            bad=ns(n,sys.executable,"-I",str(HERE/"recovery_core.py"),"check",str(file),check=False)
            core.require(bad.returncode!=0 and "firewall drift" in bad.stderr and not d.exists(),"drift not rejected")
            (pdir/"persist").write_text("synthetic persistent state\n")
            print("PREFLIGHT DRIFT NEGATIVE PASS",mode,flush=True)
            worker=subprocess.Popen([*command,"apply",str(file)])
            mark="armed" if mode=="before" else "ready"
            def ready():
                core.require(worker.poll() in (None,0),"apply failed")
                return (d/mark).exists()
            core.wait(ready,12)
            if mode in ("before","after"):
                worker.kill(); core.require(worker.wait(timeout=3)==-signal.SIGKILL,"kill failed")
                print("SIGKILL",mode,flush=True)
            else: core.require(worker.wait(timeout=3)==0,"apply failed")
            early=ns(n,sys.executable,"-I",str(HERE/"recovery_core.py"),"finalize",str(file),check=False)
            core.require(early.returncode!=0 and "no rollback proof" in early.stderr and d.exists(),"premature finalize not rejected")
            if mode=="before": probe("closed")
            else:
                probe("expiry")
                core.require(bool(ns(n,"ss","-H","-lnt","sport = :8443").stdout.strip()),"no listener before runtime deadline")
                core.require(bool(ns(n,"ss","-Htnp","state","established","sport = :8443").stdout.strip()),"no established flow before deadline")
                core.wait(lambda:not ns(n,"ss","-H","-lnt","sport = :8443").stdout.strip(),20)
            core.wait(lambda:(d/"rollback.ok").exists(),50)
            core.wait(lambda:all(run("systemctl","show",n+"-"+s,"-p","ActiveState","--value").stdout.strip()=="inactive" for s in ("proxy.service","rollback.service","rollback.timer")),8)
            probe("closed")
            ns(n,sys.executable,"-I",str(d/"recovery.py"),"rollback",str(d/"profile.json"))
            ns(n,sys.executable,"-I",str(HERE/"recovery_core.py"),"finalize",str(file))
            core.require(not d.exists(),"runtime dir remains")
            core.require(core.digest(ns(n,"nft","-s","list","ruleset").stdout)==cfg["ruleset"],"baseline drift")
            probe("closed"); success=True
            print("EXACT CORE PASS",mode,flush=True)
        finally:
            if worker and worker.poll() is None: worker.kill(); worker.wait(timeout=3)
            if not success and d.exists():
                print("DIAGNOSTICS",ns(n,"nft","-j","-a","list","ruleset",check=False).stdout,flush=True)
                for s in ("proxy.service","rollback.service","rollback.timer"):
                    print(run("systemctl","show",n+"-"+s,"-p","ActiveState","-p","Result","-p","MainPID",check=False).stdout,flush=True)
                print(run("journalctl","-u",n+"-rollback.service","--no-pager","-n","30",check=False).stdout,flush=True)
            # Disposable test cleanup only; never count this as rollback success.
            for u in (n+"-proxy",n+"-rollback.timer",n+"-rollback.service",n+"-backend","vr-fixture-"+n.rsplit("-",1)[-1]):
                run("systemctl","stop",u,check=False)
            if made:
                core.require(not run("ip","netns","pids",n).stdout.strip(),"namespace processes remain")
                run("ip","netns","del",n)
            if d.exists():
                import shutil
                shutil.rmtree(d)
        core.require(success,"scenario failed")
if __name__=="__main__":
    core.require(os.getuid()==0 and os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted","disposable hosted runner only")
    core.require(pathlib.Path("/proc/1/comm").read_text().strip()=="systemd","systemd required")
    for mode in ("normal","after","before"): scenario(mode)
    print("EXACT CORE SYNTHETIC PASS",flush=True)
