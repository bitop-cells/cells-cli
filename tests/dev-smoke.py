"""Opt in only on an empty trusted pilot. No preexisting test objects reused."""
import hashlib
import json
import os
from pathlib import Path
import pty
import secrets
import select
import subprocess
import tempfile
import time

def call(*args, reject=False):
    p=subprocess.run(["cells-ctl",*args], capture_output=True, text=True, timeout=105)
    assert p.returncode==(2 if reject else 0), (args[0],p.stderr[:200])
    return json.loads(p.stderr if reject else p.stdout)


def terminal(cid):
    master,slave=pty.openpty()
    child=subprocess.Popen(["cells-ctl","terminal",cid],stdin=slave,stdout=slave,stderr=slave)
    os.close(slave)
    data=b""
    try:
        def until(match):
            nonlocal data
            end=time.monotonic()+15
            while match not in data:
                assert time.monotonic()<end and child.poll() is None, "guest PTY did not respond"
                if select.select([master],[],[],1)[0]:
                    data+=os.read(master,16384)
        until(b"Ctrl-]")
        os.write(master,b"cd /tmp; HELLO=live; tty\r")
        until(b"/dev/pts/")
        os.write(master,b'echo "$HELLO:$PWD"\r')
        until(b"live:/tmp")
        os.write(master,b"exit\r")
        assert child.wait(15)==0
    finally:
        if child.poll() is None:child.terminate();child.wait()
        os.close(master)


assert call("overview")["cells"]==[]
suffix=secrets.token_hex(5)
name="g-"+suffix
created=call("run",name,"--class","micro","--ttl","360","--image","ubuntu","--network","packages",
             "--region","homelab","--trust","private")
owner=created["host"]
cid=created["id"]
clone=None
image=None
try:
    with tempfile.TemporaryDirectory() as d:
        files=Path(d)
        blob=secrets.token_bytes(104832)
        (files/"in.bin").write_bytes(blob)
        checksum=hashlib.sha256(blob).hexdigest()
        assert call("upload",cid,str(files/"in.bin"),"data.bin")["sha256"]==checksum
        call("upload",cid,str(files/"in.bin"),"../bad",reject=True)
        call("upload",cid,str(files/"in.bin"),"data.bin",reject=True)
        call("download",cid,"data.bin",str(files/"out.bin"))
        assert (files/"out.bin").read_bytes()==blob
        call("download",cid,"data.bin",str(files/"out.bin"),reject=True)
        exported=Path(call("export",cid,"data.bin")["path"])
        assert exported.name==checksum and exported.read_bytes()==blob
        print("PASS: binary transfer, checksum, path and collision refusal", flush=True)
        terminal(cid)
        print("PASS: guest PTY with persistent cwd and variables",flush=True)
        probe=call("exec",cid,"head /etc/resolv.conf; getent ahostsv4 pypi.org; echo dns=$?; command -v curl; command -v apt; test -s /etc/ssl/certs/ca-certificates.crt && echo roots; date -u")
        assert "dns=0" in probe["output"] and "roots" in probe["output"]
        index=call("exec",cid,"mkdir /tmp/index && chown _apt /tmp/index && test -s /etc/ssl/certs/ca-certificates.crt && /usr/lib/apt/apt-helper download-file https://archive.ubuntu.com/ubuntu/dists/noble/InRelease /tmp/index/noble.release >/dev/null && gpgv --keyring /usr/share/keyrings/ubuntu-archive-keyring.gpg /tmp/index/noble.release 2>&1 | grep \"Good signature\"")
        assert index["exit_code"]==0 and "Good signature" in index["output"]
        print("PASS: Ubuntu DNS, authenticated HTTPS and signed Ubuntu index",flush=True)
        for destination,expected in [("pypi.org:443","200"),("169.254.169.254:443","403"),("example.org:443","403"),("pypi.org:80","403")]:
            code="exec 5<>/dev/tcp/127.0.0.1/3128; printf 'CONNECT "+destination+" HTTP/1.1\\r\\n\\r\\n' >&5; head -1 <&5"
            assert expected in call("exec",cid,code)["output"],destination
        print("PASS: package egress policy",flush=True)
        assert call("stop",cid)["state"]=="stopped"
        call("image","capture",cid+"@1",name)
        image=name
        assert call("delete",cid+"@1")["disk_removed"]
        cid=None
        assert exported.read_bytes()==blob
        exported.unlink()
        assert any(s["name"]=="img-"+name for s in call("image","custom"))
        spec=files/"template.json"
        spec.write_text(json.dumps({"image":image,"host":owner,"cpu":"2","memory":"2Gi","ttl":"120"}))
        new=call("template",str(spec),"copy-"+suffix)
        clone=new["id"]
        assert new["vcpu"]==2 and new["network"]=="none"
        call("start",clone)
        assert checksum in call("exec",clone,"sha256sum data.bin")["output"]
        assert call("exec",clone,"echo ${https_proxy:-not-set}")["output"].strip()=="not-set"
        print("PASS: retained export, reusable image, fresh isolated template")
finally:
    for obj in (cid,clone):
        if obj: assert call("delete",obj)["disk_removed"]
    if image: call("--host",owner,"image","delete",image)
assert call("list")==[]
