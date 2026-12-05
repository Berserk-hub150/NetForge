"""Offline TShark metadata analysis. Never export secrets or packet payloads."""
import csv
import io
import math
import os
import subprocess
import tempfile
import zipfile
from pathlib import Path
from collections import Counter, defaultdict

MAX_FRAMES=50000
FIELDS="""frame.number frame.time_epoch frame.len frame.cap_len frame.protocols eth.src eth.dst ip.src ip.dst ipv6.src ipv6.dst tcp.stream tcp.seq tcp.len tcp.flags.fin tcp.flags.reset tcp.srcport tcp.dstport udp.srcport udp.dstport tcp.flags.syn tcp.flags.ack tcp.analysis.retransmission tcp.analysis.fast_retransmission tcp.analysis.duplicate_ack tcp.analysis.lost_segment tcp.analysis.ack_rtt dns.qry.name dns.flags.response dns.flags.rcode dns.qry.type dns.a dns.aaaa tls.handshake.type tls.handshake.extensions_server_name tls.handshake.version tls.handshake.ciphersuite http.request.method http.response.code http.host http.content_type http.content_length arp.src.proto_ipv4 arp.src.hw_mac arp.opcode wlan.sa wlan.da wlan.bssid wlan.ssid wlan.fc.type_subtype wlan.fc.retry wlan.fc.protected wlan_radio.channel wlan_radio.signal_dbm wlan.rsn.version eapol.version dhcp.option.dhcp smb2.cmd sip.Method sip.Status-Code""".split()

def truth(value):
    return str(value).lower() in {"1","true","yes"}

def analyze_rows(rows,limit=MAX_FRAMES):
    protocols=Counter(); endpoints=Counter(); edges=Counter(); flows=Counter()
    timeline=defaultdict(Counter); arp=defaultdict(set); macs=Counter()
    dns=[]; tls=[]; http=[]; wifi=[]; discovery=[]; transport=[]; packets=[]
    streams=defaultdict(lambda:{'segments':defaultdict(list),'packets':0,'bytes':0,'syn':False,'fin':False,'reset':False}); wifi_aps=defaultdict(lambda:{'ssids':set(),'channels':set(),'frames':0,'retry':0,'protected':0,'eapol':0,'signal':[]});
    ports=set(); errors=Counter(); auth_risk=Counter(); syns=defaultdict(set)
    first=None; last=None; total=0; count=0; truncated=False; rtts=[]
    def limited_append(items,row,cap=2000):
        if len(items)<cap:items.append(row)
    for r in rows:
        if count>=limit:
            truncated=True;break
        g=lambda k:r.get(k,"") or ""
        try:
            t=float(g("frame.time_epoch"));size=int(g("frame.cap_len") or g("frame.len"))
            if not math.isfinite(t) or size<0:continue
        except ValueError:continue
        count+=1;total+=size
        first=t if first is None else min(first,t);last=t if last is None else max(last,t)
        src=g("ip.src") or g("ipv6.src") or g("eth.src") or g("wlan.sa")
        dst=g("ip.dst") or g("ipv6.dst") or g("eth.dst") or g("wlan.da")
        layers=g("frame.protocols").split(":")
        proto=next((x for x in ("dns","mdns","nbns","http","tls","smb2","smb","ftp","telnet","sip","ssdp","dhcp","arp","eapol","wlan","icmp","icmpv6","tcp","udp") if x in layers),"other")
        protocols[proto]+=1
        timeline[int(t)][proto]+=size
        for a in (src,dst):
            if a:endpoints[a]+=size
        for a in (g("eth.src"),g("eth.dst"),g("wlan.sa"),g("wlan.da")):
            if a:macs[a]+=1
        if src and dst:
            edges[tuple(sorted((src,dst)))+(proto,)]+=size
        sp=g("tcp.srcport") or g("udp.srcport");dp=g("tcp.dstport") or g("udp.dstport")
        if sp and dp:flows[(src,dst,proto,sp,dp)]+=size
        frame=g("frame.number")
        stream=g("tcp.stream")
        if stream and stream.isdigit():
            s=streams[stream];s["packets"]+=1;s["bytes"]+=size
            s["syn"]|=truth(g("tcp.flags.syn"));s["fin"]|=truth(g("tcp.flags.fin"));s["reset"]|=truth(g("tcp.flags.reset"))
            try:
                seq=int(g("tcp.seq"));length=int(g("tcp.len"))
                if length>0:s["segments"][(src,sp,dst,dp)].append((seq,seq+length))
            except ValueError:pass
        bssid=g("wlan.bssid")
        if bssid:
            ap=wifi_aps[bssid];ap["frames"]+=1;ap["retry"]+=truth(g("wlan.fc.retry"));ap["protected"]+=truth(g("wlan.fc.protected"));ap["eapol"]+=bool(g("eapol.version"))
            if g("wlan.ssid"):ap["ssids"].add(g("wlan.ssid")[:100])
            if g("wlan_radio.channel"):ap["channels"].add(g("wlan_radio.channel"))
            try:
                signal=float(g("wlan_radio.signal_dbm"))
                if math.isfinite(signal):ap["signal"].append(signal)
            except ValueError:pass
        base={"frame":frame,"source":src,"destination":dst}
        limited_append(packets,{**base,"time":t,"protocol":proto,"bytes":size,"source_port":sp,"destination_port":dp},5000)
        if truth(g("tcp.flags.syn")):
            if truth(g("tcp.flags.ack")):ports.add((src,sp))
            elif src and dst and dp:syns[(src,dst)].add(dp)
        for field in ("retransmission","fast_retransmission","duplicate_ack","lost_segment"):
            if g("tcp.analysis."+field):
                errors[field]+=1
                limited_append(transport,{**base,"event":field})
        if g("tcp.analysis.ack_rtt"):
            try:
                value=float(g("tcp.analysis.ack_rtt"))*1000
                if math.isfinite(value) and value>=0:rtts.append(value)
            except ValueError:pass
        if g("dns.qry.name"):
            name=g("dns.qry.name")[:253]
            code=g("dns.flags.rcode")
            if truth(g("dns.flags.response")) and code not in ("","0","0x0000"):errors["dns_error"]+=1
            if len(name)>100:errors["long_dns_name"]+=1
            limited_append(dns,{**base,"name":name,"response":truth(g("dns.flags.response")),"rcode":code,"type":g("dns.qry.type"),"answers":g("dns.a") or g("dns.aaaa")})
        if g("tls.handshake.type"):
            limited_append(tls,{**base,"handshake":g("tls.handshake.type"),"server_name":g("tls.handshake.extensions_server_name")[:253],"version":g("tls.handshake.version"),"cipher":g("tls.handshake.ciphersuite")})
        if g("http.request.method") or g("http.response.code"):
            limited_append(http,{**base,"method":g("http.request.method"),"status":g("http.response.code"),"host":g("http.host")[:253],"content_type":g("http.content_type")[:100],"content_length":g("http.content_length")})
        if g("arp.src.proto_ipv4") and g("arp.src.hw_mac"):
            arp[g("arp.src.proto_ipv4")].add(g("arp.src.hw_mac"))
        if "wlan" in layers or g("eapol.version"):
            limited_append(wifi,{**base,"bssid":g("wlan.bssid"),"ssid":g("wlan.ssid")[:100],"subtype":g("wlan.fc.type_subtype"),"eapol":bool(g("eapol.version"))})
        for service in ("smb","smb2","sip","ssdp","dhcp","mdns","nbns","lldp","cdp","stp","ftp","telnet","ldap","kerberos","ntlmssp","smtp","imap","pop"):
            if service in layers:
                limited_append(discovery,{**base,"service":service,"command":g("smb2.cmd") or g("sip.Method") or g("dhcp.option.dhcp"),"status":g("sip.Status-Code")})
        for service in ("ftp","telnet","http","smtp","imap","pop","ldap"):
            if service in layers and "tls" not in layers:auth_risk[service]+=1
    findings=[]
    for name,value in errors.items():
        findings.append({"kind":name,"count":value,"note":"Heuristic or dissector indication; verify packet context."})
    for address,values in arp.items():
        if len(values)>1:findings.append({"kind":"ARP mapping conflict","address":address,"count":len(values),"note":"Multiple MACs observed; could be failover or spoofing."})
    for (a,b),values in syns.items():
        if len(values)>=20:findings.append({"kind":"Many destination ports","source":a,"destination":b,"count":len(values),"note":"Possible scanning or legitimate service discovery."})
    stream_rows=[]
    for key,s in sorted(streams.items(),key=lambda item:int(item[0]))[:2000]:
        directions=[]
        for (src,sp,dst,dp),segments in s.pop("segments").items():
            merged=[]
            for a,b in sorted(segments):
                if merged and a<=merged[-1][1]:merged[-1][1]=max(b,merged[-1][1])
                else:merged.append([a,b])
            directions.append({"source":src,"source_port":sp,"destination":dst,"destination_port":dp,
                               "unique_payload_bytes":sum(b-a for a,b in merged),
                               "sequence_gaps":max(0,len(merged)-1)})
        stream_rows.append({"stream":key,**s,"directions":directions})
    aps=[{"bssid":key,"ssids":sorted(a["ssids"]),"channels":sorted(a["channels"]),"frames":a["frames"],"retry_frames":a["retry"],"protected_frames":a["protected"],"eapol_frames":a["eapol"],"mean_signal_dbm":round(sum(a["signal"])/len(a["signal"]),2) if a["signal"] else None} for key,a in sorted(wifi_aps.items())[:2000]]
    duration=last-first if first is not None else 0
    return {"summary":{"packets":count,"captured_frame_bytes":total,"duration_seconds":round(duration,3),"truncated":truncated,
                       "mean_bits_per_second":round(total*8/duration,2) if duration>0 else None},
            "protocols":[{"protocol":p,"packets":n} for p,n in protocols.most_common()],
            "hosts":[{"address":a,"bytes":n} for a,n in endpoints.most_common(500)],
            "connections":[{"source":a,"destination":b,"protocol":p,"bytes":n} for (a,b,p),n in edges.most_common(1000)],
            "flows":[{"source":a,"destination":b,"protocol":p,"source_port":s,"destination_port":d,"bytes":n} for (a,b,p,s,d),n in flows.most_common(2000)],
            "timeline":[{"second":t-int(first),**dict(c)} for t,c in sorted(timeline.items())[:2000]] if first is not None else [],
            "open_ports":[{"host":a,"port":p} for a,p in sorted(ports)[:2000]],
            "dns":dns,"tls":tls,"http":http,"files":[r for r in http if r["content_type"] and r["status"]],
            "arp":[{"ip":a,"macs":sorted(m)} for a,m in sorted(arp.items())[:2000]],
            "ethernet":[{"mac":a,"frames":n} for a,n in macs.most_common(500)],
            "wifi":wifi,"wifi_aps":aps,"tcp_streams":stream_rows,"discovery":discovery,"tcp_events":transport,
            "tcp_summary":{"events":dict(errors),"mean_ack_rtt_ms":round(sum(rtts)/len(rtts),3) if rtts else None},
            "plaintext_protocol_risk":[{"protocol":p,"frames":n,"note":"Protocol exposure indicator, not proof of leaked credentials."} for p,n in auth_risk.items()],
            "findings":findings[:2000],"packets":packets,
            "notes":["Rows and graph are capped. Captured length used when available; original frame length is fallback.","No password, challenge-response hash, payload or file content export. TLS is not decrypted.","Port observations are based on captured SYN-ACK packets, not live scans."]}

def analyze(data):
    with tempfile.TemporaryDirectory() as tmp:
        path=os.path.join(tmp,"capture.pcap")
        with open(path,"wb") as file:file.write(data)
        # Discover fields for the installed Wireshark version.
        fields=subprocess.run(["tshark","-G","fields"],capture_output=True,text=True,timeout=20,check=True)
        available={line.split("\t")[2] for line in fields.stdout.splitlines() if line.startswith("F\t") and len(line.split("\t"))>2}
        selected=[f for f in FIELDS if f in available]
        argv=["tshark","-n","-r",path,"-c",str(MAX_FRAMES+1),"-T","fields","-E","header=y","-E","separator=/t","-E","quote=d","-E","occurrence=f"]
        for field in selected:argv.extend(["-e",field])
        out=subprocess.run(argv,capture_output=True,timeout=60,check=True)
        if len(out.stdout)>40*1024*1024:raise ValueError("Decoded metadata exceeds 40 MB")
        report=analyze_rows(csv.DictReader(io.StringIO(out.stdout.decode("utf-8","replace")),delimiter="\t"))
        report["unsupported_fields"]=sorted(set(FIELDS)-set(selected))
        return report


def recover_http(data):
    """Use TShark HTTP reassembly; export only recognized document/image signatures."""
    with tempfile.TemporaryDirectory() as tmp:
        path=Path(tmp)/"input.pcap"
        path.write_bytes(data)
        out=Path(tmp)/"objects";out.mkdir()
        subprocess.run(["tshark","-n","-r",str(path),"-c",str(MAX_FRAMES),
                        "-q","--export-objects","http,"+str(out)],
                       stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,timeout=60,check=True)
        buffer=io.BytesIO()
        total=0;count=0
        with zipfile.ZipFile(buffer,"w",zipfile.ZIP_DEFLATED) as z:
            for file in sorted(out.iterdir()):
                if count>=100:break
                if not file.is_file() or file.is_symlink() or file.stat().st_size>10*1024*1024:continue
                with file.open("rb") as stream:header=stream.read(16)
                suffix=next((ext for magic,ext in [(b"%PDF-",".pdf"),(b"\x89PNG\r\n\x1a\n",".png"),(b"\xff\xd8\xff",".jpg"),(b"GIF87a",".gif"),(b"GIF89a",".gif")] if header.startswith(magic)),None)
                if suffix is None:continue
                if total+file.stat().st_size>25*1024*1024:break
                count+=1;total+=file.stat().st_size
                z.write(file,f"object-{count:03d}"+suffix)
            z.writestr("README.txt","Recovered from unencrypted HTTP only. Files are untrusted; inspect offline before opening. Signatures do not prove safety or completeness. No executable, HTML, credential or arbitrary stream export.")
        return buffer.getvalue(),count
