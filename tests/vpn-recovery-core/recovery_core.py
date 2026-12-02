#!/usr/bin/env python3
"""Recovery core v2. No real endpoint/profile included. Production CLI locked."""
import contextlib, fcntl, hashlib, ipaddress, json, os, pathlib, shutil, socket, subprocess, sys, time
P=pathlib.Path
ACT="/usr/bin/systemd-socket-activate"
PROXY="/usr/lib/systemd/systemd-socket-proxyd"
def require(ok,msg):
    if not ok: raise RuntimeError(msg)
def run(*args,data=None,fd=None,check=True,timeout=10):
    p=subprocess.run(args,input=data,text=True,capture_output=True,timeout=timeout,pass_fds=() if fd is None else (fd,))
    if check and p.returncode: raise RuntimeError(f"{args[0]} rc={p.returncode}: {p.stderr.strip()}")
    return p
def out(*args,**kw): return run(*args,**kw).stdout
def digest(s): return hashlib.sha256(s.encode()).hexdigest()
def wait(fn,sec):
    end=time.monotonic()+sec
    while time.monotonic()<end:
        if fn(): return
        time.sleep(.2)
    raise RuntimeError("deadline exceeded")
class Recovery:
    def __init__(self,profile):
        self.p=profile
        self.d=P("/run")/profile["unit"]
        self.u=profile["unit"]; self.t=profile["table"]; self.g="vr8443_gate"; self.s="vr8443_allowed"
        self.ip=str(ipaddress.IPv4Address(profile["ip"])); self.source=str(ipaddress.IPv4Address(profile["source"]))
        self.iface=profile["iface"]
        import re
        require(re.fullmatch(r"vpn-recovery-8443-[a-z0-9-]+",self.u) and re.fullmatch(r"[a-zA-Z0-9_]+",self.t) and re.fullmatch(r"[a-zA-Z0-9_-]+",self.iface),"unsafe identifiers")
        self.ns=profile.get("namespace")
        self.lab=profile["mode"]=="lab"
        require(self.lab or profile["mode"]=="production","bad mode")
        if self.lab:
            require(self.ns==self.u and self.ip=="127.0.0.2" and self.source=="127.0.0.3" and self.iface=="lo" and self.t=="lab_host","not synthetic")
            require((profile["grant"],profile["runtime"],profile["timer"])==(12,30,40),"bad lab deadlines")
        else:
            require(self.ns is None and (profile["grant"],profile["runtime"],profile["timer"])==(270,280,290),"bad production deadlines")
        self.batch=f"""add set inet {self.t} {self.s} {{ type ipv4_addr; flags timeout; }}
add element inet {self.t} {self.s} {{ {self.source} timeout {profile['grant']}s }}
add chain inet {self.t} {self.g}
add rule inet {self.t} {self.g} iifname "{self.iface}" ip saddr @{self.s} accept
add rule inet {self.t} {self.g} drop
insert rule inet {self.t} input ip daddr {self.ip} tcp dport 8443 jump {self.g} comment "{self.u}"
"""
    def root_guard(self):
        require(os.geteuid()==0 and P("/proc/1/comm").read_text().strip()=="systemd","root/systemd required")
        require(all(os.access(p,os.X_OK) for p in (ACT,PROXY)),"missing helpers")
        if self.lab:
            require({n for _,n in socket.if_nameindex()}=={"lo"} and os.stat("/proc/self/ns/net").st_ino==os.stat("/run/netns/"+self.ns).st_ino,"not isolated")
    def state(self,u,p): return out("systemctl","show",u,"-p",p,"--value").strip()
    def unit(self,s): return self.u+"-"+s
    def fingerprint(self): return digest(out("nft","-s","list","ruleset"))
    def table_hash(self): return digest(out("nft","-s","list","table","inet",self.t))
    def persistent_hash(self): return hashlib.sha256(P(self.p["persistent_file"]).read_bytes()).hexdigest()
    def inspect(self):
        if self.lab: return P(self.p["identity_file"]).read_text().strip()
        return out("docker","inspect","--format","{{.Id}} {{.State.Running}} {{.RestartCount}} {{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",self.p["container_name"]).strip()
    def listeners(self): return out("ss","-H","-lntup","( sport = :8443 )").strip()
    def no_units(self):
        # Empty glob selection has different exit semantics across systemd builds.
        # Read complete successful inventories; never accept an inventory error.
        inventories=(out("systemctl","list-units","--all","--plain","--no-legend","--no-pager"),out("systemctl","list-unit-files","--no-legend","--no-pager"))
        return not any(line.split()[0].startswith(self.u+"-") for text in inventories for line in text.splitlines() if line.strip())
    def backend(self):
        with socket.create_connection(("127.0.0.1",443),timeout=2): pass
    def baseline(self):
        require(self.fingerprint()==self.p["ruleset"] and self.table_hash()==self.p["base"] and self.persistent_hash()==self.p["persist"],"firewall drift")
        require(self.inspect()==self.p["identity"],"container drift")
    def preflight(self):
        self.root_guard()
        require(not self.d.exists(),"runtime directory exists; reconcile")
        require(self.no_units(),"unit collision")
        self.baseline(); require(not self.listeners(),"8443 occupied")
        aa=json.loads(out("ip","-j","-4","addr","show","dev",self.iface))
        found=any(ipaddress.IPv4Address(self.ip) in ipaddress.IPv4Network(f"{a['local']}/{a['prefixlen']}",strict=False) if self.lab else a.get("local")==self.ip for v in aa for a in v.get("addr_info",[]) if a.get("family")=="inet")
        require(found,"address drift")
        self.backend(); run("nft","-c","-f","-",data=self.batch); self.baseline()
        print("PREFLIGHT PASS",flush=True)
    def own_dir(self):
        self.root_guard(); st=self.d.lstat()
        require(self.d.is_dir() and not self.d.is_symlink() and st.st_uid==0 and st.st_mode&0o777==0o700,"invalid runtime directory")
    @contextlib.contextmanager
    def lock(self):
        self.own_dir()
        with (self.d/"lock").open("a") as f:
            def take():
                try: fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB); return True
                except BlockingIOError: return False
            wait(take,12); yield f.fileno()
    def proxy_ready(self):
        u=self.unit("proxy")+".service"; pid=self.state(u,"MainPID"); lines=self.listeners().splitlines()
        return self.state(u,"ActiveState")=="active" and pid.isdecimal() and int(pid)>0 and len(lines)==1 and self.ip+":8443" in lines[0].split() and f"pid={pid}," in lines[0]
    def stop_proxy(self):
        u=self.unit("proxy")+".service"; loaded=self.state(u,"LoadState")
        if loaded!="not-found":
            require(self.state(u,"Description")==self.u+" owned proxy","unknown unit identity")
            p=run("systemctl","stop",u,check=False,timeout=8)
            require(p.returncode==0 or self.state(u,"LoadState")=="not-found","proxy stop failed")
        require(self.state(u,"ActiveState") in ("inactive","failed") and self.state(u,"MainPID") in ("","0"),"proxy active")
        cg=self.state(u,"ControlGroup")
        if cg:
            root=P("/sys/fs/cgroup")/cg.lstrip("/")
            require(not root.exists() or not any(p.read_text().strip() for p in root.rglob("cgroup.procs")),"remaining processes")
        require(not self.listeners(),"8443 listening; do not kill unknown process")
        # RuntimeMaxSec intentionally yields a failed unit even after all processes die.
        # Reconcile only our stopped transient unit; never reset unrelated failures.
        if self.state(u,"ActiveState")=="failed":
            require(self.state(u,"Description")==self.u+" owned proxy","unknown failed unit identity")
            p=run("systemctl","reset-failed",u,check=False,timeout=5)
            require(p.returncode==0 or self.state(u,"LoadState")=="not-found","reset-failed failed")
        require(self.state(u,"ActiveState")=="inactive","proxy unit not inactive")
    def records(self): return json.loads(out("nft","-j","-a","list","table","inet",self.t))["nftables"]
    def owned_batch(self,rr):
        rules=[x["rule"] for x in rr if "rule" in x]
        jumps=[x for x in rules if x.get("chain")=="input" and x.get("comment")==self.u]
        gates=[x["chain"] for x in rr if x.get("chain",{}).get("name")==self.g]
        sets=[x["set"] for x in rr if x.get("set",{}).get("name")==self.s]
        if not (jumps or gates or sets): return ""
        require(len(jumps)==len(gates)==len(sets)==1,"partial/foreign resources")
        def eq(l,r,op="=="): return {"match":{"op":op,"left":l,"right":r}}
        def pl(p,f): return {"payload":{"protocol":p,"field":f}}
        require(jumps[0].get("expr")==[eq(pl("ip","daddr"),self.ip),eq(pl("tcp","dport"),8443),{"jump":{"target":self.g}}],"unexpected jump")
        actual=[x.get("expr") for x in rules if x.get("chain")==self.g]
        permitted=[[eq({"meta":{"key":"iifname"}},self.iface),eq(pl("ip","saddr"),"@"+self.s,op),{"accept":None}] for op in ("==","in")]
        require(len(actual)==2 and actual[0] in permitted and actual[1]==[{"drop":None}],"unexpected gate rules")
        require(sets[0].get("type")=="ipv4_addr" and sets[0].get("flags")==["timeout"] and "hook" not in gates[0],"unexpected set/chain")
        for elem in sets[0].get("elem",[]):
            val=elem.get("elem",{}).get("val") if isinstance(elem,dict) else elem
            require(val==self.source,"foreign set member")
        h=jumps[0]["handle"]; require(type(h) is int and h>0,"bad handle")
        return f"delete rule inet {self.t} input handle {h}\nflush chain inet {self.t} {self.g}\ndelete chain inet {self.t} {self.g}\ndelete set inet {self.t} {self.s}\n"
    def rollback(self):
        self.own_dir(); (self.d/"closed").touch(mode=0o600)
        with self.lock() as fd:
            self.stop_proxy()
            batch=self.owned_batch(self.records())
            if batch: run("nft","-f","-",data=batch,fd=fd,timeout=5)
            require(not self.owned_batch(self.records()),"owned resources remain")
            self.baseline(); self.backend(); (self.d/"rollback.ok").touch(mode=0o600)
            print("ROLLBACK PASS",flush=True)
    def apply(self):
        # Production execution is deliberately disabled in this qualification revision.
        require(self.lab,"PRODUCTION LOCKED")
        self.preflight(); self.d.mkdir(mode=0o700)
        shutil.copyfile(__file__,self.d/"recovery.py"); (self.d/"recovery.py").chmod(0o600)
        (self.d/"profile.json").write_text(json.dumps(self.p)); (self.d/"profile.json").chmod(0o600)
        nsprop=["-p","NetworkNamespacePath=/run/netns/"+self.ns] if self.ns else []
        try:
            with self.lock() as fd:
                start=time.monotonic(); (self.d/"attempted").touch(mode=0o600)
                run("systemd-run","--quiet","--unit="+self.unit("rollback"),f"--on-active={self.p['timer']}s","--timer-property=AccuracySec=1s","--timer-property=RemainAfterElapse=no","-p","Type=oneshot","-p","TimeoutStartSec=40s",*nsprop,sys.executable,"-I",str(self.d/"recovery.py"),"rollback",str(self.d/"profile.json"),fd=fd,timeout=6)
                require(self.state(self.unit("rollback")+".timer","ActiveState")=="active","timer not active")
                (self.d/"armed").touch(mode=0o600)
                if self.p.get("kill_stage")=="before": time.sleep(60); raise RuntimeError("controller not killed")
                require(not (self.d/"closed").exists(),"rollback begun")
                run("systemd-run","--quiet","--unit="+self.unit("proxy"),"--description="+self.u+" owned proxy","-p","User=nobody","-p","Group=nogroup","-p","NoNewPrivileges=yes","-p","MemoryMax=64M","-p",f"RuntimeMaxSec={self.p['runtime']}s","-p","Restart=no","-p","KillMode=control-group","-p","TimeoutStopSec=2s",*nsprop,ACT,"--listen="+self.ip+":8443",PROXY,"--connections-max=8","127.0.0.1:443",fd=fd,timeout=6)
                wait(self.proxy_ready,3); self.baseline(); require(self.proxy_ready(),"proxy identity drift")
                require(not (self.d/"closed").exists() and time.monotonic()-start<8,"late grant")
                run("nft","-f","-",data=self.batch,fd=fd,timeout=3)
                require(bool(self.owned_batch(self.records())),"grant not observed")
                (self.d/"ready").touch(mode=0o600)
                print("TEMPORARY GRANT ACTIVE",flush=True)
            if self.p.get("kill_stage")=="after": time.sleep(60); raise RuntimeError("controller not killed")
        except BaseException:
            self.rollback(); raise
    def finalize(self):
        self.own_dir()
        with self.lock():
            require((self.d/"rollback.ok").is_file(),"no rollback proof")
            require(not self.listeners() and not self.owned_batch(self.records()),"remaining resources")
            self.baseline(); self.backend()
            for suffix in ("proxy.service","rollback.service","rollback.timer"):
                require(self.state(self.unit(suffix),"ActiveState")=="inactive","unit not inactive: "+suffix)
            allowed={"recovery.py","profile.json","lock","attempted","armed","ready","closed","rollback.ok"}
            require({p.name for p in self.d.iterdir()}<=allowed,"unexpected runtime file")
            require(all(p.is_file() and not p.is_symlink() for p in self.d.iterdir()),"unexpected runtime object")
            for p in self.d.iterdir(): p.unlink()
            self.d.rmdir()
        print("FINALIZE PASS",flush=True)
def main():
    require(len(sys.argv)==3,"action/profile required")
    p=P(sys.argv[2]); require(p.is_file() and not p.is_symlink() and p.stat().st_uid==0 and p.stat().st_mode&0o077==0,"unsafe profile")
    r=Recovery(json.loads(p.read_text()))
    action=sys.argv[1]; require(r.lab,"PRODUCTION LOCKED")
    if action=="apply": r.apply()
    elif action=="rollback":
        require(P(__file__).resolve()==r.d/"recovery.py" and p.resolve()==r.d/"profile.json","not runtime copy"); r.rollback()
    elif action=="finalize": r.finalize()
    elif action=="check": r.preflight()
    else: raise RuntimeError("unknown action")
if __name__=="__main__": main()
