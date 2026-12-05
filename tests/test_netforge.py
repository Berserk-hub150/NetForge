import pytest
import ipaddress
from fastapi.testclient import TestClient
from app.engine import run, subnet, vlsm, authorized, hostname
from app.pcap import analyze_rows
from app.main import app

def test_subnet():
    d=subnet("192.168.1.50/24")
    assert d["network"]=="192.168.1.0/24" and d["usable_ipv4_hosts"]==254
    assert subnet("2001:db8::1/64")["total_addresses"]==str(2**64)

def test_vlsm():
    rows=vlsm("192.168.1.0/24","60,30,12")
    assert [r["usable_hosts"] for r in rows]==[62,30,14]
    nets=[ipaddress.ip_network(r["network"]) for r in rows]
    assert not any(a.overlaps(b) for i,a in enumerate(nets) for b in nets[i+1:])

def test_scope(monkeypatch):
    monkeypatch.setenv("NETFORGE_TARGETS","127.0.0.0/8")
    assert authorized("127.0.0.1")[1]=="127.0.0.1"
    with pytest.raises(ValueError):authorized("203.0.113.1")
    with pytest.raises(ValueError):hostname("example.com;whoami")

def test_calculators():
    assert run("binary",{"target":"255.0.0.1"})["hex"]=="ff000001"
    assert run("contains",{"target":"10.0.0.0/8","address":"10.0.0.2"})["contains"]
    assert run("mac",{"target":"02:00:00:00:00:01"})["locally_administered"]

def test_pcap():
    def row(frame,**kw):
        return {"frame.number":str(frame),"frame.time_epoch":str(frame),"frame.len":"100",
                "frame.protocols":"eth:ip:udp:dns","ip.src":"10.0.0.2","ip.dst":"10.0.0.1",**kw}
    report=analyze_rows([row(1,**{"dns.qry.name":"example.test"}),
        row(2,**{"dns.qry.name":"example.test","dns.flags.response":"1","dns.flags.rcode":"3"}),
        row(3,**{"arp.src.proto_ipv4":"10.0.0.1","arp.src.hw_mac":"00:00:00:00:00:01"}),
        row(4,**{"arp.src.proto_ipv4":"10.0.0.1","arp.src.hw_mac":"00:00:00:00:00:02"})])
    assert report["summary"]["packets"]==4
    assert report["summary"]["captured_frame_bytes"]==400
    assert report["connections"][0]["bytes"]==400
    assert {f["kind"] for f in report["findings"]}=={"dns_error","ARP mapping conflict"}
    assert analyze_rows([row(1),row(2)],limit=1)["summary"]["truncated"]

def test_api():
    c=TestClient(app)
    assert c.get("/").status_code==200
    assert len(c.get("/api/tools").json())==55
    assert c.post("/api/run/subnet",json={"options":{}}).status_code==403
    r=c.post("/api/run/subnet",json={"options":{"target":"10.0.0.1/8"}},headers={"X-NetForge":"1"})
    assert r.status_code==200 and r.json()["network"]=="10.0.0.0/8"
    assert c.get("/",headers={"host":"untrusted.example"}).status_code==403
    assert c.post("/api/run/subnet",json={"options":{}},headers={"X-NetForge":"1","Origin":"https://untrusted.example"}).status_code==403

def test_tshark_integration():
    import shutil
    import struct
    from app.pcap import analyze
    if not shutil.which("tshark"):
        pytest.skip("TShark unavailable")
    ethernet=bytes.fromhex("ffffffffffff0200000000010806")
    arp=struct.pack("!HHBBH",1,0x0800,6,4,1)+bytes.fromhex("0200000000010a0000020000000000000a000001")
    packet=ethernet+arp
    capture=struct.pack("<IHHIIII",0xa1b2c3d4,2,4,0,0,65535,1)
    capture+=struct.pack("<IIII",1700000000,0,len(packet),len(packet))+packet
    report=analyze(capture)
    assert report["summary"]["packets"]==1
    assert report["protocols"][0]["protocol"]=="arp"
    assert report["arp"][0]["ip"]=="10.0.0.2"

def test_intel_offline():
    from app.intel import run,registry
    assert run("base64",{"target":"NetForge","mode":"encode"})["result"]=="TmV0Rm9yZ2U="
    assert run("hex",{"target":"4869","mode":"decode"})["result"]=="Hi"
    assert run("domain-normalize",{"target":"example.com"})["ascii"]=="example.com"
    assert run("url-inspect",{"target":"https://example.com/x"})["host"]=="example.com"
    assert registry("192.0.2.1",[[["192.0.0.0/8"],["https://a.example/"]],[["192.0.2.0/24"],["https://b.example/"]]],"ipv4")=="https://b.example"
    assert run("timestamp",{"target":"0"})["utc"]=="1970-01-01T00:00:00+00:00"

def test_stream_and_wifi_metadata():
    from app.pcap import analyze_rows
    row={"frame.time_epoch":"1","frame.len":"100","frame.protocols":"eth:ip:tcp","ip.src":"10.0.0.1","ip.dst":"10.0.0.2","tcp.stream":"0","tcp.srcport":"1234","tcp.dstport":"80","tcp.seq":"1","tcp.len":"10","wlan.bssid":"00:00:00:00:00:01","wlan_radio.channel":"6"}
    result=analyze_rows([row,{**row,"tcp.seq":"6"}])
    assert result["tcp_streams"][0]["directions"][0]["unique_payload_bytes"]==15
    assert result["wifi_aps"][0]["channels"]==["6"]
