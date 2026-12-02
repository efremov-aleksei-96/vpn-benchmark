#!/usr/bin/env python3
"""Disposable synthetic CI only. No external endpoints, VPN data or production actions."""
import fcntl, json, os, pathlib, shutil, signal, socket, subprocess, sys, time, uuid
from contextlib import contextmanager
P=pathlib.Path
PROXY="/usr/lib/systemd/systemd-socket-proxyd"
ACTIVATE="/usr/bin/systemd-socket-activate"
BACK=("127.0.0.1",443)
FRONT=("127.0.0.2",8443)
ALLOW="127.0.0.3"
DENY="127.0.0.4"
def run(*args, data=None, check=True, limit=10):
    p=subprocess.run(args,input=data,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=limit)
    if check and p.returncode: raise RuntimeError(f"{args}: {p.returncode} {p.stderr}")
    return p
def ns(d,*args,**kw): return run("ip","netns","exec",d.name,*args,**kw)
def ctl(*args,**kw): return run("systemctl",*args,**kw)
def show(unit,prop): return ctl("show",unit,"-p",prop,"--value").stdout.strip()
def wait(fn,seconds):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        if fn(): return
        time.sleep(.2)
    raise AssertionError("deadline exceeded")
def marker(d,name): (d/name).touch(mode=0o600)
def guard(d):
    assert d.parent==P("/run") and d.name.startswith("vpn8443-lab-") and len(d.name)==28
    assert d.is_dir() and d.stat().st_uid==0 and d.stat().st_mode&0o777==0o700
    assert all(c in "0123456789abcdef" for c in d.name[12:])
@contextmanager
def lock(d):
    with (d/"lock").open("a") as f:
        def take():
            try: fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB); return True
            except BlockingIOError: return False
        wait(take,8)
        yield
def unit(d,suffix): return d.name+"-"+suffix
def active(name): return ctl("is-active","--quiet",name,check=False).returncode==0
def listener(d,port): return bool(ns(d,"ss","-H","-lnt",f"sport = :{port}").stdout.strip())
def stopped(name):
    if show(name,"ActiveState") not in ("inactive","failed") or show(name,"MainPID") not in ("0",""): return False
    group=show(name,"ControlGroup")
    if group:
        root=P("/sys/fs/cgroup")/group.lstrip("/")
        if root.exists() and any(p.read_text().strip() for p in root.rglob("cgroup.procs")): return False
    return True
def stop(name):
    p=ctl("stop",name,check=False)
    if p.returncode and show(name,"LoadState")!="not-found": raise RuntimeError(p.stderr)
    assert show(name,"ActiveState") in ("inactive","failed")
    if name.endswith(".service"): assert stopped(name)
def rules(d): return ns(d,"nft","-s","list","table","inet","lab_host").stdout
def records(d): return json.loads(ns(d,"nft","-j","-a","list","table","inet","lab_host").stdout)["nftables"]
def rollback(d):
    guard(d); marker(d,"closed")
    with lock(d):
        stop(unit(d,"proxy")+".service")
        assert not listener(d,8443)
        rr=records(d)
        jumps=[x["rule"]["handle"] for x in rr if "rule" in x and x["rule"].get("chain")=="input" and x["rule"].get("comment")=="lab-owned-jump"]
        assert len(jumps)<=1
        if jumps:
            h=jumps[0]; assert isinstance(h,int)
            ns(d,"nft","-f","-",data=f"delete rule inet lab_host input handle {h}\nflush chain inet lab_host gate_8443\ndelete chain inet lab_host gate_8443\ndelete set inet lab_host allowed_8443\n")
        assert rules(d)==(d/"baseline").read_text()
        marker(d,"rollback.ok")
def transient(d,suffix,*args,props=()):
    argv=["systemd-run","--quiet","--unit="+unit(d,suffix)]
    for p in props: argv+=["-p",p]
    run(*argv,*args,limit=6)
def setup(d,mode):
    guard(d)
    with lock(d):
        assert not (d/"closed").exists()
        start=time.monotonic()
        marker(d,"attempted")
        run("systemd-run","--quiet","--unit="+unit(d,"rollback"),"--on-active=40s","--timer-property=AccuracySec=1s","-p","Type=oneshot","-p","TimeoutStartSec=20s",sys.executable,"-I",str(d/"lab.py"),"rollback",str(d),limit=6)
        assert active(unit(d,"rollback")+".timer")
        marker(d,"armed")
        if mode=="before": time.sleep(60); raise AssertionError("controller was not killed")
        transient(d,"proxy",ACTIVATE,"--listen=127.0.0.2:8443",PROXY,"--connections-max=8","127.0.0.1:443",
          props=("NetworkNamespacePath=/run/netns/"+d.name,"User=nobody","Group=nogroup","NoNewPrivileges=yes","MemoryMax=64M","RuntimeMaxSec=30s","Restart=no","KillMode=control-group","TimeoutStopSec=2s"))
        wait(lambda:listener(d,8443),3)
        assert not (d/"closed").exists() and time.monotonic()-start<8
        ns(d,"nft","-f","-",limit=3,data="""add set inet lab_host allowed_8443 { type ipv4_addr; flags timeout; }
add element inet lab_host allowed_8443 { 127.0.0.3 timeout 12s }
add chain inet lab_host gate_8443
add rule inet lab_host gate_8443 iifname "lo" ip saddr @allowed_8443 accept
add rule inet lab_host gate_8443 drop
insert rule inet lab_host input ip daddr 127.0.0.2 tcp dport 8443 jump gate_8443 comment "lab-owned-jump"
""")
        marker(d,"ready")
    if mode=="after": time.sleep(60); raise AssertionError("controller was not killed")
def exchange(dst,src):
    with socket.create_connection(dst,1,(src,0)) as s:
        payload=b"\x00\xff"+bytes(range(256))*4
        s.sendall(payload)
        got=b""
        while len(got)<len(payload):
            b=s.recv(len(payload)-len(got))
            assert b; got+=b
        assert got==payload
def denied(dst,src):
    try: exchange(dst,src)
    except (TimeoutError,ConnectionRefusedError,ConnectionResetError): return
    raise AssertionError("unexpected access")
def isolated():
    assert {name for _,name in socket.if_nameindex()}=={"lo"}, "not an isolated namespace"
def client(mode):
    isolated()
    exchange(BACK,DENY)
    if mode=="closed": denied(FRONT,ALLOW); return
    exchange(FRONT,ALLOW); denied(FRONT,DENY)
    if mode=="expiry":
        with socket.create_connection(FRONT,1,(ALLOW,0)) as s:
            s.sendall(b"held"); assert s.recv(4)==b"held"
            time.sleep(13)
            s.sendall(b"expired")
            try: got=s.recv(7)
            except TimeoutError: got=b""
            assert got==b""
        denied(FRONT,ALLOW)
        exchange(BACK,DENY)
def backend():
    isolated()
    import socketserver
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            while b:=self.request.recv(65536): self.request.sendall(b)
    class Server(socketserver.ThreadingTCPServer):
        allow_reuse_address=True; daemon_threads=True
    with Server(BACK,Handler) as s: s.serve_forever()
def probe(d,mode):
    ns(d,sys.executable,"-I",str(d/"lab.py"),"client",mode,limit=25)
def scenario(mode):
    d=P("/run")/("vpn8443-lab-"+uuid.uuid4().hex[:16])
    d.mkdir(mode=0o700)
    shutil.copyfile(__file__,d/"lab.py")
    made=False; worker=None; ok=False
    try:
        run("ip","netns","add",d.name); made=True
        ns(d,"ip","link","set","lo","up")
        assert len(ns(d,"ip","-o","link","show").stdout.splitlines())==1
        ns(d,"nft","-f","-",data="""table inet lab_host {
 chain input {
  type filter hook input priority filter; policy accept;
  ct state established,related accept
  tcp dport { 22, 443 } accept
  tcp dport 8443 drop
 }
}
""")
        (d/"baseline").write_text(rules(d))
        bad=ns(d,"nft","-f","-",check=False,data="add chain inet lab_host atomic_probe\nadd rule inet lab_host nonexistent_chain drop\n")
        assert bad.returncode!=0 and rules(d)==(d/"baseline").read_text()
        print("atomic invalid batch leaves baseline unchanged PASS",mode,flush=True)
        transient(d,"backend",sys.executable,"-I",str(d/"lab.py"),"backend",
          props=("NetworkNamespacePath=/run/netns/"+d.name,"RuntimeMaxSec=100s","Restart=no","KillMode=control-group"))
        wait(lambda:listener(d,443),4)
        probe(d,"closed")
        worker=subprocess.Popen([sys.executable,"-I",str(d/"lab.py"),"setup",str(d),mode])
        target="armed" if mode=="before" else "ready"
        def ready():
            assert worker.poll() in (None,0),f"setup exit {worker.returncode}"
            return (d/target).exists()
        wait(ready,12)
        if mode in ("after","before"):
            worker.kill(); assert worker.wait(timeout=3)==-signal.SIGKILL
            print("controller SIGKILL",mode,flush=True)
        else: assert worker.wait(timeout=3)==0
        if mode=="before":
            assert not listener(d,8443); probe(d,"closed")
        else:
            probe(d,"expiry")
            # A live process with an expired ingress grant distinguishes TTL from service death.
            assert active(unit(d,"proxy")+".service") and listener(d,8443)
            assert ns(d,"nft","get","element","inet","lab_host","allowed_8443","{",ALLOW,"}",check=False).returncode!=0
            print("TTL, source restriction, established flow and backend PASS",mode,flush=True)
            # A client FIN sent after grant expiry is dropped. Require an actual
            # established server-side socket, not merely an open listener.
            assert ns(d,"ss","-Htnp","state","established","sport = :8443").stdout.strip()
            print("established server socket present before service deadline PASS",mode,flush=True)
            wait(lambda:not listener(d,8443) and stopped(unit(d,"proxy")+".service"),20)
            assert not ns(d,"ss","-Htnp","state","established","sport = :8443").stdout.strip()
            print("independent service runtime deadline PASS",mode,flush=True)
        # Do not call rollback before observing the independent timer outcome.
        wait(lambda:(d/"rollback.ok").exists(),50)
        assert not listener(d,8443) and rules(d)==(d/"baseline").read_text()
        probe(d,"closed")
        # Second rollback must be idempotent even after the timer has run.
        rollback(d)
        assert rules(d)==(d/"baseline").read_text()
        print("timer, baseline, backend, idempotence PASS",mode,flush=True)
        ok=True
    finally:
        if worker and worker.poll() is None: worker.kill(); worker.wait(timeout=3)
        if made:
            if (d/"baseline").exists() and (d/"attempted").exists(): rollback(d)
            stop(unit(d,"rollback")+".timer"); stop(unit(d,"rollback")+".service")
            stop(unit(d,"backend")+".service")
            assert not ns(d,"ip","link","show",check=False).returncode
            assert not run("ip","netns","pids",d.name).stdout.strip()
            run("ip","netns","del",d.name)
        shutil.rmtree(d)
    assert ok
def main():
    assert os.getuid()==0 and P("/proc/1/comm").read_text().strip()=="systemd"
    assert os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
    for c in ("nft","ip","ss","systemd-run","systemctl"): assert shutil.which(c)
    for c in (PROXY,ACTIVATE): assert os.access(c,os.X_OK)
    print(run("systemd","--version").stdout.splitlines()[0],run("nft","--version").stdout.strip(),flush=True)
    for mode in ("normal","after","before"): scenario(mode)
    print("FULL SYNTHETIC ROLLBACK PASS",flush=True)
if __name__=="__main__":
    if len(sys.argv)==1: main()
    elif sys.argv[1]=="client": client(sys.argv[2])
    elif sys.argv[1]=="backend": backend()
    elif sys.argv[1]=="setup": setup(P(sys.argv[2]),sys.argv[3])
    elif sys.argv[1]=="rollback": rollback(P(sys.argv[2]))
    else: raise SystemExit(2)
