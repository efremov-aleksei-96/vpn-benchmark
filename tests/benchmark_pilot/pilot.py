#!/usr/bin/env python3
"""One synthetic RAW Vision measurement pilot; no production execution path."""
import csv
import datetime as dt
import resource
import hashlib
import importlib.util
import io
import json
import os
import pathlib
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import uuid

ROOT = pathlib.Path(__file__).resolve().parents[2]
HERE = pathlib.Path(__file__).resolve().parent
BASE = "233de46ca3216016758e17d033b5af9c18bf829f"
ACCEPTED = "ec413d91e8da8460f2b1ad1defd38a7b69592559"
SBOX = "ghcr.io/sagernet/sing-box@sha256:0788ffbddab2c68a99a2dd4780bbc50902f159af6f589df3ee74a8389d278279"
CLIENT_SHA = "699a1b510aa4396b2176d32d1181920399ebf1e267835da6f3b598d0f7c24968"
MITA_REV = "bcd14b88d0fb7e7707bb80e5d7f6c33675d26c06"
NS = "vb-client"
NET = ["ip", "netns", "exec", NS]
MAX = 4 * 1024 * 1024
T1 = 65536
STARTED = time.monotonic()
DEADLINE = STARTED + 24 * 60
CLEANUP_DEADLINE = STARTED + 29 * 60
WIRE_CAP = 256 * 1024 * 1024
RUN_ID = uuid.uuid4().hex
fixture_identity = None
wire_start = None
records = []
gates = {f"P{i:02d}": "NOT_RUN" for i in range(1, 10)}
identity = {}
uncertain = False

class Refuse(RuntimeError):
    pass

def need(ok, label):
    if not ok:
        raise Refuse(label)

def cmd(*args, timeout=45, ok=True, env=None, bounded=True):
    global uncertain
    limit = DEADLINE if bounded else CLEANUP_DEADLINE
    remaining = limit - time.monotonic()
    need(remaining > 1, "time_budget")
    timeout = min(timeout, remaining)
    try:
        p = subprocess.run(list(map(str, args)), cwd=ROOT, env=env,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired):
        uncertain = True
        raise Refuse("unknown_command_outcome") from None
    if ok and p.returncode:
        raise Refuse("command_failed_" + pathlib.Path(str(args[0])).name)
    return p

def out(*args, **kw):
    return cmd(*args, **kw).stdout.decode().strip()

def jsonout(*args, **kw):
    return json.loads(out(*args, **kw))

def digest(data):
    return hashlib.sha256(data).hexdigest()

def payload(ident, size):
    return hashlib.shake_256(ident.encode("ascii")).digest(size)

def gate():
    need(os.geteuid() == 0 and os.environ.get("GITHUB_ACTIONS") == "true"
         and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
         and os.environ.get("GITHUB_REPOSITORY") == "efremov-aleksei-96/vpn-benchmark"
         and os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
         and os.environ.get("GITHUB_REF") in ("refs/heads/main", "refs/heads/measurement-pilot-v11")
         and os.environ.get("PILOT_CONFIRMED") == "true"
         and os.environ.get("PILOT_BUDGET_CONFIRMED") == "true", "hosted_manual_only")
    need(not any(os.environ.get(x) for x in ("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_API_VERSION")),
         "docker_override")
    need(out("docker", "context", "show") == "default"
         and out("docker", "context", "inspect", "default", "--format",
                 "{{.Endpoints.docker.Host}}") == "unix:///var/run/docker.sock", "local_docker")
    for name in ("python3", "curl", "docker", "ip", "nft", "tcpdump", "ss", "setpriv",
                 "openssl", "git", "tar", "nsenter", "iptables-legacy-save", "ip6tables-legacy-save",
                 "iptables-nft-save", "ip6tables-nft-save"):
        need(shutil.which(name), "missing_" + name)
    protected = ["candidate", "ci", "tests/a10", ".github/workflows/integration.yml",
                 ".github/workflows/a10.yml"]
    git = ["git", "-c", "safe.directory=" + str(ROOT)]
    need(cmd(*git, "diff", "--quiet", BASE, "--", *protected, ok=False).returncode == 0,
         "protected_source_drift")
    need(cmd(*git, "diff", "--quiet", ACCEPTED, "--", *protected,
             ":(exclude)ci/release_v161/README.md", ok=False).returncode == 0, "accepted_source_drift")
    need(not out("docker", "ps", "-aq"), "existing_containers")
    identity.update(commit=out(*git, "rev-parse", "HEAD"), accepted=ACCEPTED,
                    kernel=out("uname", "-sr"), arch=out("uname", "-m"),
                    curl=out("curl", "--version").splitlines()[0],
                    python=sys.version.split()[0], runner="ubuntu-24.04",
                    cpu_count=os.cpu_count(), memory_kib=int(pathlib.Path("/proc/meminfo").read_text().split()[1]),
                    local_only=True, resource_limits={"cpu_cores":0.75,"sbox_mib":384,"mita_mib":256,"pids":128})
    need(identity["arch"] == "x86_64", "arch")

def rc_module():
    spec = importlib.util.spec_from_file_location("pilot_rc", ROOT / "ci/release_v161/benchmark.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def cli(action, bounded=True):
    global uncertain
    try:
        p = cmd(sys.executable, "ci/release_v161/benchmark.py", action,
                timeout={"status":30,"stop":60,"rollback":90}.get(action,180), ok=False, bounded=bounded)
    except Refuse:
        uncertain = True
        raise
    if p.returncode != 0:
        if action in ("apply", "stop", "rollback"):
            uncertain = True
        raise Refuse("rc_" + action + "_refused")
    return p.stdout.decode().strip()

def state(bounded=True):
    s = json.loads(cli("status", bounded=bounded))
    need(isinstance(s, dict) and not s.get("recovery_required"), "rc_recovery_required")
    return s

def ready(bounded=True):
    s = state(bounded=bounded)
    need(s.get("phase") == "local_ready_external_pending" and s.get("local_ready") is True
         and s.get("containers") == s.get("networks") == 2
         and s.get("legacy4") == s.get("legacy6") == "owned"
         and s.get("primary_present") is True, "rc_not_ready")
    topology(bounded=bounded)
    return s

def topology(bounded=True):
    need(fixture_identity is not None, "fixture_identity_missing")
    inode, host_index, peer_index = fixture_identity
    need(os.stat("/run/netns/" + NS).st_ino == inode, "namespace_replaced")
    for prefix, dev, index in (([], "vb-wan", host_index), (["-n", NS], "vb-peer", peer_index)):
        rows = jsonout("ip", *prefix, "-j", "addr", "show", "dev", dev, bounded=bounded)
        need(len(rows) == 1 and rows[0]["ifindex"] == index and "LOWER_UP" in rows[0]["flags"], "link_replaced")
    rows = jsonout("ip", "-n", NS, "-j", "-4", "addr", "show", "dev", "lo", bounded=bounded)
    need(len(rows) == 1 and {(x["local"], x["prefixlen"]) for x in rows[0]["addr_info"] if x["family"]=="inet"} ==
         {("127.0.0.1",8),("198.18.254.4",32),("198.18.254.5",32),("198.18.254.6",32)}, "loopback_drift")
    routes = jsonout("ip", "-n", NS, "-j", "-4", "route", "show", "table", "main", bounded=bounded)
    need(len(routes)==1 and routes[0].get("dst")=="198.18.254.0/29" and routes[0].get("dev")=="vb-peer", "client_route_drift")
    routes6 = jsonout("ip", "-n", NS, "-j", "-6", "route", "show", "table", "main", bounded=bounded)
    need(all(x.get("dst")=="fe80::/64" and x.get("dev")=="vb-peer" for x in routes6), "client_ipv6_route_drift")
    for suffix in ("4","5","6"):
        route = jsonout("ip", "-j", "-4", "route", "get", "198.18.254."+suffix, bounded=bounded)
        need(len(route)==1 and route[0].get("dev")=="vb-wan", "receiver_route_drift")

def wire_bytes(bounded=True):
    rows = jsonout("ip", "-n", NS, "-s", "-j", "link", "show", "dev", "vb-peer", bounded=bounded)
    need(len(rows)==1, "wire_counter_missing")
    stats = rows[0].get("stats64") or rows[0].get("stats")
    need(stats is not None, "wire_counter_missing")
    return int(stats["rx"]["bytes"]) + int(stats["tx"]["bytes"])

def inventory(bounded=True):
    """Structural, counter-free snapshot; uncertainty is a failure, not equality."""
    result = {"nft":out("nft","-s","list","ruleset",bounded=bounded),
              "links":sorted((x["ifname"],x["ifindex"]) for x in jsonout("ip","-j","link","show",bounded=bounded)),
              "namespaces":out("ip","netns","list",bounded=bounded).splitlines(),
              "networks":sorted(out("docker","network","ls","-q","--no-trunc",bounded=bounded).splitlines()),
              "containers":sorted(out("docker","ps","-aq","--no-trunc",bounded=bounded).splitlines())}
    for name in ("iptables-legacy-save","ip6tables-legacy-save","iptables-nft-save","ip6tables-nft-save"):
        result[name]="\n".join(x for x in out(name,bounded=bounded).splitlines() if not x.startswith("#"))
    return result

def redacted_config(value):
    if isinstance(value,dict):
        return {k:("<redacted>" if k in {"uuid","private_key","public_key","short_id","password","certificate_path","key_path"} else redacted_config(v)) for k,v in value.items()}
    if isinstance(value,list):
        return [redacted_config(v) for v in value]
    return value

def prepare(work):
    cmd("bash", "ci/transaction_v2/prepare-docker.sh", timeout=360)
    identity["docker"] = out("docker", "version", "--format", "{{.Server.Version}}/{{.Server.APIVersion}}")
    need(identity["docker"] == "29.1.3/1.52", "docker_version")
    identity["storage"] = out("docker", "info", "--format", "{{.Driver}}")
    archive = work / "sbox.tar.gz"
    cmd("curl", "-q", "-fsSL", "--proto", "=https", "--max-time", "120",
        "https://github.com/SagerNet/sing-box/releases/download/v1.14.4/sing-box-1.14.4-linux-amd64.tar.gz",
        "-o", archive, timeout=125)
    need(digest(archive.read_bytes()) == CLIENT_SHA, "client_digest")
    folder = work / "sbox-client"
    folder.mkdir(mode=0o755)
    cmd("tar", "-xzf", archive, "-C", folder)
    binaries = list(folder.rglob("sing-box"))
    need(len(binaries) == 1 and binaries[0].is_file() and not binaries[0].is_symlink(), "client_binary")
    for p in [folder, *folder.rglob("*")]:
        if p.is_dir():
            p.chmod(0o755)
    binary = binaries[0]
    need(os.access(binary, os.X_OK), "client_not_executable")
    identity.update(client=out(binary, "version").splitlines()[0],
                    client_archive_sha256=CLIENT_SHA, client_binary_sha256=digest(binary.read_bytes()))
    need(identity["client"] == "sing-box version 1.14.4", "client_version")
    cmd("docker", "pull", "--platform", "linux/amd64", SBOX, timeout=180)
    sbox = out("docker", "image", "inspect", SBOX, "--format", "{{.Id}}")
    need(re.fullmatch(r"sha256:[0-9a-f]{64}", sbox), "server_image")
    identity.update(server_image=sbox, server_digest=SBOX,
                    server=out("docker", "run", "--rm", "--pull", "never", "--network", "none",
                               "--entrypoint", "sing-box", sbox, "version").splitlines()[0])
    need(identity["server"] == "sing-box version 1.14.4", "server_version")
    cmd("git", "clone", "--depth", "1", "--branch", "v3.39.0",
        "https://github.com/enfein/mieru.git", work / "mieru", timeout=120)
    need(out("git", "-C", work / "mieru", "rev-parse", "HEAD") == MITA_REV, "mita_revision")
    need(out("git", "-C", work / "mieru", "rev-parse", "HEAD:LICENSE") == "f288702d2fa16d3cdf0035b15a9fcbc552cd88e7", "mita_license_blob")
    cmd("docker", "build", "-t", "vb-mita-pilot", "-f",
        work / "mieru/deployments/docker/mita/Dockerfile", work / "mieru", timeout=300)
    mita = out("docker", "image", "inspect", "vb-mita-pilot", "--format", "{{.Id}}")
    need(re.fullmatch(r"sha256:[0-9a-f]{64}", mita), "mita_image")
    identity.update(mita_revision=MITA_REV, mita_image=mita,
                    license_basis={"sing_box":"GPL-3.0-or-later; v1.14.4 LICENSE blob 175f35038fd936eb50439a4eb12d64501feb830c",
                                   "mita":"GPL-3.0; exact source LICENSE blob f288702d2fa16d3cdf0035b15a9fcbc552cd88e7"},
                    prior_server_evidence="GitHub run 46021453555 job 140581845915: same manifest digest, version 1.14.4",
                    mita_reproducible_build=False)
    uid, gid = map(int, out("docker", "run", "--rm", "--pull", "never", "--network", "none",
                            "--user", "65532:65532", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                            "--read-only", "--entrypoint", "/bin/sh", mita, "-ec", "id -u mita; id -g mita").split())
    need(uid > 0 and gid > 0, "mita_identity")
    keys = out("docker", "run", "--rm", "--pull", "never", "--network", "none",
               "--user", "65532:65532", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
               "--entrypoint", "sing-box", sbox, "generate", "reality-keypair")
    private = re.search(r"(?m)^PrivateKey:\s*(\S+)$", keys)
    public = re.search(r"(?m)^PublicKey:\s*(\S+)$", keys)
    need(private and public, "key_generation")
    env = dict(os.environ, VB_WORK=str(work), VB_MITA_UID=str(uid), VB_MITA_GID=str(gid),
               VB_KEY=private.group(1), VB_PUB=public.group(1))
    cmd(sys.executable, "ci/render.py", env=env)
    os.environ.update(VB_MITA_UID=str(uid), VB_MITA_GID=str(gid), VB_SBOX_IMAGE=sbox, VB_MITA_IMAGE=mita)
    return binary, uid, gid, sbox, mita

def setup_rc(rc, work, uid, gid, sbox, mita):
    global uncertain, fixture_identity
    lab = rc.lab
    lab.sources()
    need(not os.path.lexists(rc.WORK) and not os.path.lexists(rc.LOCK), "rc_existing")
    lab.no_ns(NS)
    need(not {"vb-wan", "vb-peer"} & {x["ifname"] for x in jsonout("ip", "-j", "link", "show")}, "existing_link")
    uncertain = True
    rc.initialize_lock()
    rc.WORK.mkdir(mode=0o700)
    w = rc.WORK
    for name, owner, group, mode in (("mita.json", uid, gid, 0o600), ("firewall.nft", 0, 0, 0o600),
                                      ("resolv.conf", 0, 0, 0o644)):
        lab.copy_owned(work / name, w / name, owner, group, mode)
    acme = w / "acme"
    acme.mkdir(mode=0o700)
    (acme / "staging").mkdir(mode=0o700)
    for p in (acme, acme / "staging"):
        os.chown(p, 65532, 65532)
    for name in ("cert.pem", "key.pem"):
        lab.copy_owned(work / name, acme / name, 65532, 65532, 0o600)
    config = json.loads((work / "sing-box-lab.json").read_text())
    config["inbounds"][1]["tls"].update(certificate_path="/acme/cert.pem", key_path="/acme/key.pem")
    p = w / "sing-box.json"
    p.write_text(json.dumps(config))
    os.chown(p, 65532, 65532)
    p.chmod(0o600)
    cmd("docker", "run", "--rm", "--pull", "never", "--network", "none",
        "--user", "65532:65532", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--read-only", "--mount", f"type=bind,src={work / 'sing-box-acme.json'},dst=/config.json,readonly",
        "--entrypoint", "sing-box", sbox, "check", "-c", "/config.json")
    # Any setup exception after this point retains the disposable fixture.
    uncertain = True
    cmd("ip", "netns", "add", NS)
    inode = os.stat("/run/netns/" + NS).st_ino
    cmd("ip", "link", "add", "vb-wan", "type", "veth", "peer", "name", "vb-peer", "netns", NS)
    index = jsonout("ip", "-j", "link", "show", "dev", "vb-wan")[0]["ifindex"]
    lab.configure_fixture(index, inode, "PILOT")
    peer_index = jsonout("ip", "-n", NS, "-j", "link", "show", "dev", "vb-peer")[0]["ifindex"]
    fixture_identity = (inode, index, peer_index)
    for suffix in ("4", "5", "6"):
        cmd("ip", "-n", NS, "addr", "add", "198.18.254." + suffix + "/32", "dev", "lo")
    for suffix in ("4", "5", "6"):
        route = jsonout("ip", "-j", "route", "get", "198.18.254." + suffix)
        need(len(route) == 1 and route[0].get("dev") == "vb-wan", "receiver_route")
    topology()
    m = dict(uid=uid, gid=gid, sbox=sbox, mita=mita, ifindex=index, boot_id=rc.boot_id())
    m["files"] = rc.fingerprints(m)
    rc.save_journal(w / "fixture.json", m)
    h = rc.Host(m)
    h.wan_guard()
    # Snapshot unrelated canaries using the accepted implementation.
    baseline = lab.canaries(h, True)
    uncertain = False
    return inode, index, h, baseline

def spawn(args, log, err=None):
    def limit_file():
        resource.setrlimit(resource.RLIMIT_FSIZE, (256 * 1024, 256 * 1024))
    f = open(log, "xb")
    e = open(err, "xb") if err is not None else f
    try:
        return subprocess.Popen(list(map(str, args)), cwd=ROOT, stdout=f, stderr=e, preexec_fn=limit_file)
    finally:
        f.close()
        if e is not f:
            e.close()

def stop_process(p, sig=signal.SIGTERM):
    global uncertain
    if p is None:
        return
    if p.poll() is None:
        p.send_signal(sig)
    try:
        p.wait(timeout=5)
    except subprocess.TimeoutExpired:
        uncertain = True
        raise Refuse("owned_process_exit_unverified") from None

def events(log):
    data = log.read_bytes()
    need(len(data) <= 256 * 1024, "receiver_log_cap")
    # Ignore only a final in-progress line; complete malformed records fail closed.
    return [json.loads(x) for x in data.splitlines() if x] if data.endswith(b"\n") else [
        json.loads(x) for x in data.split(b"\n")[:-1] if x]

def wait_until(fn, label, seconds=5):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if fn():
            return
        time.sleep(.05)
    raise Refuse(label)

def capture_start(work, ident):
    log, err = work / (ident + ".cap"), work / (ident + ".caperr")
    filt = ("ip and tcp and (tcp[13] & 18 = 2) and "
            "((src host 198.18.254.2 and dst host 172.30.241.2 and dst port 18443) or "
            "(src host 172.30.241.2 and (dst host 198.18.254.4 or dst host 198.18.254.6) and dst port 443))")
    p = spawn(["tcpdump", "-i", "br-vb-sbox", "-nn", "-tt", "-l", "-s", "96", "-c", "64", filt], log, err)
    try:
        wait_until(lambda: p.poll() is None and b"listening on" in err.read_bytes(), "capture_not_ready")
    except BaseException:
        stop_process(p, signal.SIGINT)
        raise
    return p, log, err

def capture_finish(p, log, err, address):
    need(p.poll() is None, "capture_ended_early")
    stop_process(p, signal.SIGINT)
    need(re.search(rb"(?m)^0 packets dropped by kernel$", err.read_bytes()), "capture_loss_unknown")
    data = log.read_text()
    need(len(data) < 65536, "capture_cap")
    ingress = re.findall(r"198\.18\.254\.2\.\d+ > 172\.30\.241\.2\.18443:", data)
    egress = re.findall(r"172\.30\.241\.2\.\d+ > " + re.escape(address) + r"\.443:", data)
    return dict(ingress_syn=len(ingress), egress_syn=len(egress))

def start_client(work, binary, bad):
    config = work / "clients" / ("raw-bad.json" if bad else "raw-good.json")
    need(not out(*NET, "ss", "-H", "-lnt", "sport = :19080"), "client_listener_exists")
    home = pathlib.Path(tempfile.mkdtemp(dir=work / "clients", prefix="pilot-"))
    os.chown(home, 65532, 65532)
    prefix = NET + ["setpriv", "--reuid=65532", "--regid=65532", "--clear-groups", "--no-new-privs",
                    "env", "HOME=" + str(home), "XDG_CONFIG_HOME=" + str(home), "XDG_CACHE_HOME=" + str(home)]
    cmd(*prefix, binary, "check", "-c", config)
    p = spawn(prefix + [binary, "run", "-c", config], work / ("client-" + uuid.uuid4().hex + ".log"))
    try:
        def listening():
            if p.poll() is not None:
                raise Refuse("client_exited")
            q = cmd(*NET, "ss", "-H", "-lnt", "sport = :19080", timeout=3, ok=False)
            return q.returncode == 0 and b"127.0.0.1:19080" in q.stdout
        wait_until(listening, "client_not_ready")
        return p
    except BaseException:
        stop_process(p)
        raise

def transfer(work, binary, log, *, path="direct", kind="get", size=T1, address="198.18.254.4",
             block=None, fault=None):
    ident = uuid.uuid4().hex
    record = dict(run_id=RUN_ID, attempt=ident, utc=dt.datetime.now(dt.timezone.utc).isoformat(),
                  stage="T2" if block is not None else "T1", profile="BASE-01" if path == "direct" else "VL-21-h01",
                  block=block, path=path, direction=kind, intended_bytes=size, fault=fault,
                  status="INVALID", limit_seconds=15, limit_bytes=MAX)
    records.append(record)
    print(json.dumps({"event":"attempt_start",**record},sort_keys=True),flush=True)
    client = cap = None
    before = events(log)
    body = work / (ident + ".body")
    source = work / (ident + ".upload")
    expected = payload(ident, size)
    want = digest(expected)
    try:
        ready()
        wire_before = wire_bytes()
        need(wire_start is not None and 0 <= wire_before-wire_start < WIRE_CAP, "wire_budget")
        if path != "direct":
            cap, caplog, caperr = capture_start(work, ident)
            client = start_client(work, binary, path == "bad")
        port = 444 if fault == "unavailable" else 443
        url = f"https://{address}:{port}/{kind}/{ident}/{size}"
        args = NET + ["curl", "-q", "--silent", "--show-error", "--http1.1", "--proto", "=https",
                      "--cacert", str(work / "target.pem"), "--connect-timeout", "5",
                      "--max-time", "0.5" if fault == "timeout" else "15",
                      "--max-filesize", str(MAX), "--output", str(body), "--write-out", "%{json}"]
        args += (["--proxy", "", "--noproxy", "*", "--interface", "198.18.254.2"] if path == "direct"
                 else ["--proxy", "socks5h://127.0.0.1:19080", "--noproxy", ""])
        if kind == "put":
            source.write_bytes(bytes([expected[0] ^ 1]) + expected[1:] if fault == "digest" else expected)
            args += ["--request", "POST", "--header", "Expect:", "--data-binary", "@" + str(source)]
        env = {k: v for k, v in os.environ.items() if k.lower() not in
               ("http_proxy", "https_proxy", "all_proxy", "no_proxy", "curl_home", "ssl_cert_file", "ssl_cert_dir")}
        start = time.monotonic_ns()
        p = cmd(*args, url, timeout=18, ok=False, env=env)
        record["elapsed_ns"] = time.monotonic_ns() - start
        record["curl_exit"] = p.returncode
        after_wire = wire_bytes()
        need(after_wire >= wire_before and after_wire-wire_start <= WIRE_CAP, "wire_budget_or_counter_reset")
        record["veth_rx_tx_bytes"] = after_wire-wire_before
        metrics = json.loads(p.stdout)
        record.update({k: metrics.get(k) for k in ("http_code", "size_download", "size_upload",
                                                     "time_total", "time_connect", "time_starttransfer")})
        if cap is not None:
            record["network"] = capture_finish(cap, caplog, caperr, address)
            cap = None
        if fault == "timeout":
            time.sleep(2.1)
        # Bounded wait for receipt; do not treat log lag as rejection.
        if p.returncode == 0 and fault not in ("timeout", "unavailable"):
            wait_until(lambda: any(e.get("attempt") == ident and e.get("event") == "receipt"
                                   for e in events(log)), "receipt_missing", seconds=3)
        after = events(log)
        need(after[:len(before)] == before, "receiver_log_changed")
        new = after[len(before):]
        role = "canary" if address.endswith(".6") else "receiver"
        accepts = [e for e in new if e.get("event") == "accept" and e.get("role") == role]
        receipts = [e for e in new if e.get("event") == "receipt" and e.get("attempt") == ident]
        record["receiver_receipts"] = receipts
        record["receiver_accepts"] = len(accepts)
        record["received_bytes"] = body.stat().st_size if body.exists() else 0
        record["expected_sha256"] = want
        record["response_sha256"] = digest(body.read_bytes()) if body.exists() else None
        if path == "bad" or (path == "raw" and role == "canary"):
            need(p.returncode in (28, 35, 97) and not accepts and not receipts
                 and record["network"]["ingress_syn"] > 0 and record["network"]["egress_syn"] == 0,
                 "negative_path_not_proven")
            record["status"] = "PASS"
            record["observed_status"] = "FAIL"
            record["reason"] = "expected_denial"
        elif fault == "unavailable":
            need(p.returncode == 7 and not accepts and not receipts, "unavailable_not_detected")
            record["status"] = "PASS"
            record["observed_status"] = "INVALID"
            record["reason"] = "expected_unavailable"
        elif fault == "timeout":
            need(p.returncode == 28 and any(e.get("event") == "begin" and e.get("attempt") == ident for e in new),
                 "timeout_not_detected")
            record["status"] = "PASS"
            record["observed_status"] = "INCOMPLETE"
            record["reason"] = "expected_timeout"
        elif fault == "digest":
            need(p.returncode == 0 and metrics.get("http_code") == 422 and len(receipts) == 1
                 and receipts[0].get("ok") is False and receipts[0].get("digest") != want,
                 "digest_fault_not_detected")
            record["status"] = "PASS"
            record["observed_status"] = "INVALID"
            record["reason"] = "expected_digest_mismatch"
        else:
            peer = "198.18.254.2" if path == "direct" else "198.18.254.1"
            need(p.returncode == 0 and metrics.get("http_code") == 200 and len(receipts) == 1
                 and len(accepts) == 1 and accepts[0].get("peer") == peer, "transfer_not_confirmed")
            receipt = receipts[0]
            need(receipt.get("ok") is True and receipt.get("size") == size
                 and receipt.get("digest") == want and receipt.get("peer") == peer
                 and receipt.get("role") == role and receipt.get("kind") == kind, "receipt_mismatch")
            need(body.is_file() and (body.read_bytes() == (expected if kind == "get" else want.encode("ascii"))),
                 "payload_mismatch")
            need(metrics.get("size_download" if kind == "get" else "size_upload") == size
                 and isinstance(metrics.get("time_total"), (int, float)) and metrics["time_total"] > 0,
                 "curl_metrics_mismatch")
            if path == "raw":
                need(record["network"]["ingress_syn"] > 0 and record["network"]["egress_syn"] > 0,
                     "raw_path_not_proven")
            record["goodput_bps"] = size * 8 / metrics["time_total"]
            record["status"] = "PASS"
        ready()
        return record
    except BaseException as exc:
        record["status"] = "INVALID"
        record["reason"] = str(exc) if isinstance(exc, Refuse) else type(exc).__name__
        raise
    finally:
        try:
            try:
                if client is not None:
                    stop_process(client)
            finally:
                if cap is not None:
                    stop_process(cap, signal.SIGINT)
            for p in (body, source):
                p.unlink(missing_ok=True)
        except BaseException:
            record["status"]="INVALID"
            record["reason"]="attempt_cleanup_unverified"
            raise
        finally:
            print(json.dumps({"event":"attempt_end",**record},sort_keys=True,allow_nan=False),flush=True)

def drop_counter():
    rules = jsonout("nft", "-j", "list", "chain", "inet", "vpn_benchmark", "forward")["nftables"]
    return sum(e.get("counter",{}).get("packets",0) for item in rules
               if any("drop" in x for x in item.get("rule",{}).get("expr",[]))
               for e in item.get("rule",{}).get("expr",[]))

def ingress_control():
    # The accepted source readiness check requires the exact /29 tester addresses.
    for src, expect in (("198.18.254.2", "allow"), ("198.18.254.3", "deny"), ("198.18.254.2", "allow")):
        before = drop_counter()
        cmd(*NET, sys.executable, "ci/probe.py", src, "198.18.254.1", "18443", expect)
        after = drop_counter()
        need(expect != "deny" or after>before, "source_drop_unobserved")
        records.append(dict(run_id=RUN_ID, attempt=uuid.uuid4().hex, stage="T1", profile="VL-21-h01",
                            test="source_ingress", source=src, expected=expect, drop_delta=after-before, status="PASS"))

def cleanup(rc, inode, index, h, baseline, receiver, initial):
    global uncertain
    if uncertain:
        stop_process(receiver)
        raise Refuse("recovery_required")
    # Never use runner destruction as a successful rollback.
    ready(bounded=False)
    cli("stop", bounded=False)
    s = state(bounded=False)
    need(s.get("phase") == "stopped", "stop_not_verified")
    for port in (18443, 18444, 18445):
        cmd(*NET, sys.executable, "ci/probe.py", "198.18.254.2", "198.18.254.1", str(port),
            "deny", bounded=False)
    cli("rollback", bounded=False)
    s = state(bounded=False)
    need(s.get("phase") == "rolled_back_local_external_pending" and s.get("containers") == 0
         and s.get("networks") == 0 and not s.get("primary_present")
         and s.get("legacy4") == s.get("legacy6") == "absent", "rollback_not_verified")
    run = rc.read_json(rc.WORK / "journal.json")["run"]
    h.verify_absence(run)
    need(rc.lab.canaries(h) == baseline, "unrelated_canaries_changed")
    stop_process(receiver)
    need(os.stat("/run/netns/" + NS).st_ino == inode, "namespace_identity")
    link = jsonout("ip", "-j", "link", "show", "dev", "vb-wan", bounded=False)
    need(len(link) == 1 and link[0]["ifindex"] == index, "link_identity")
    for family in (4, 6):
        h.cmd(h.legacy_binary(family), "-t", "filter", "-F", "VB2_CANARY")
        h.cmd(h.legacy_binary(family), "-t", "filter", "-X", "VB2_CANARY")
    h.cmd("nft", "delete", "table", "inet", "vb2_canary")
    cmd("ip", "link", "del", "vb-wan", bounded=False)
    cmd("ip", "netns", "del", NS, bounded=False)
    rc.lab.no_ns(NS)
    cmd("bash", "ci/verify-cleanup.sh", bounded=False)
    need(inventory(bounded=False)==initial,"unrelated_inventory_drift")
    # Keep root-owned RC journal/lock as evidence, do not unlink/recreate.
    gates["P08"] = "PASS"

def main():
    global uncertain, wire_start
    os.umask(0o077)
    work = receiver = rc = None
    active = False
    fixture_created = False
    result = "BLOCKED"
    reason = "not_started"
    try:
        gate()
        rc = rc_module()
        work = pathlib.Path(tempfile.mkdtemp(prefix="vb-pilot-"))
        work.chmod(0o755)  # required by existing non-root client fixture
        binary, uid, gid, sbox, mita = prepare(work)
        initial = inventory()
        inode, index, h, baseline = setup_rc(rc, work, uid, gid, sbox, mita)
        fixture_created = True
        # Both native client configurations must pass; no credential values in logs.
        for config in ("raw-good.json","raw-bad.json"):
            cmd(*NET, "setpriv","--reuid=65532","--regid=65532","--clear-groups","--no-new-privileges",
                binary,"check","-c",work/"clients"/config)
        safe_profile = {"client":redacted_config(json.loads((work/"clients/raw-good.json").read_text())),
                        "server":redacted_config(json.loads((rc.WORK/"sing-box.json").read_text()))}
        identity["profile_fingerprint"] = digest(json.dumps(safe_profile,sort_keys=True).encode())
        wire_start = wire_bytes()
        log = work / "receiver.jsonl"
        receiver = spawn(NET + [sys.executable, HERE / "receiver.py", work / "target.pem", work / "target.key"],
                         log, work / "receiver.err")
        wait_until(lambda: receiver.poll() is None and any(e.get("event") == "ready" for e in events(log)),
                   "receiver_not_ready")
        cli("preflight")
        cli("apply")
        active = True
        ready()
        gates["P01"] = "PASS"
        transfer(work, binary, log, kind="get")
        transfer(work, binary, log, kind="put")
        gates["P03"] = "PASS"
        transfer(work, binary, log, path="raw", kind="get")
        transfer(work, binary, log, path="raw", kind="put")
        gates["P04"] = "PASS"
        # Positive egress/receipt establishes receiver reachability; verify actual neighbor.
        for suffix in ("4","5"):
            neighbors=jsonout("ip","-j","neigh","show","to","198.18.254."+suffix,"dev","vb-wan")
            need(len(neighbors)==1 and neighbors[0].get("lladdr") and not set(neighbors[0].get("state",[])) & {"FAILED","INCOMPLETE"}, "receiver_neighbor_unverified")
        gates["P02"] = "PASS"
        # Verify the allowed and forbidden destination's live receivers independently.
        transfer(work, binary, log, address="198.18.254.6")
        ingress_control()
        transfer(work, binary, log, path="raw")
        transfer(work, binary, log, path="bad")
        transfer(work, binary, log, path="raw")
        transfer(work, binary, log, address="198.18.254.6")
        transfer(work, binary, log, path="raw", address="198.18.254.6")
        transfer(work, binary, log, address="198.18.254.6")
        transfer(work, binary, log, path="raw")
        gates["P05"] = "PASS"
        transfer(work, binary, log, kind="put", fault="digest")
        transfer(work, binary, log, fault="unavailable")
        transfer(work, binary, log, kind="delay", fault="timeout")
        gates["P06"] = "PASS"
        for block in range(1, 4):
            for path in ("direct", "raw", "direct"):
                for kind in ("get", "put"):
                    transfer(work, binary, log, path=path, kind=kind, size=MAX, block=block)
        measured = [x for x in records if x.get("stage")=="T2"]
        need(len(measured)==18 and all(x["status"]=="PASS" for x in measured), "screening_record_count")
        need(sum(x["intended_bytes"] for x in measured)==72*1024*1024, "payload_budget")
        for block in range(1,4):
            subset=[x for x in measured if x["block"]==block]
            need([x["path"] for x in subset]==["direct","direct","raw","raw","direct","direct"],"control_order")
            for x in subset:
                if x["path"]=="raw":
                    x["control_ids"]=[a["attempt"] for a in subset if a["path"]=="direct" and a["direction"]==x["direction"]]
        identity["veth_rx_tx_bytes_total"] = wire_bytes()-wire_start
        need(0<=identity["veth_rx_tx_bytes_total"]<=WIRE_CAP,"wire_budget")
        gates["P07"] = "PASS"
        # Operator-confirmed free public runner, fixed synthetic scope and no paid
        # resources in this workflow. Actual billing is an external post-run check.
        gates["P09"] = "PASS"
        result, reason = "PASS", "all_measurement_gates_passed_cleanup_pending"
    except Refuse as exc:
        result, reason = ("INCOMPLETE" if active else "BLOCKED"), str(exc)
    except BaseException as exc:
        result, reason = "INVALID", type(exc).__name__
    finally:
        try:
            if active:
                cleanup(rc, inode, index, h, baseline, receiver, initial)
                receiver = None
            elif receiver is not None:
                stop_process(receiver)
            if fixture_created and not active:
                # Do not silently call a partial pre-apply fixture clean.
                result, reason = "RECOVERY_REQUIRED", "preapply_fixture_retained"
            # Retain local evidence on failure; no broad cleanup, no replay.
        except BaseException:
            result, reason = "RECOVERY_REQUIRED", "cleanup_not_verified"
        if uncertain:
            result, reason = "RECOVERY_REQUIRED", "unknown_state"
        if result == "PASS" and not all(v == "PASS" for v in gates.values()):
            result, reason = "INCOMPLETE", "mandatory_gate_missing"
        elif result == "PASS":
            reason = "synthetic_pilot_only"
        summary = dict(schema="vpn-benchmark-pilot-v1", run_id=RUN_ID, profile="VL-21-h01",
                       status=result, reason=reason, gates=gates, identity=identity,
                       comparison="direct_local_calibration_only", attempts=records)
        print(json.dumps(summary, sort_keys=True, allow_nan=False), flush=True)
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=["attempt", "profile", "block", "path", "direction",
                                                "status", "curl_exit", "goodput_bps"], extrasaction="ignore")
        writer.writeheader()
        writer.writerows(records)
        print(buf.getvalue(), flush=True)
        # No PASS/zero exit while any mandatory gate is incomplete.
    return 0 if all(v == "PASS" for v in gates.values()) and result == "PASS" else 1

if __name__ == "__main__":
    raise SystemExit(main())
