"""Bounded local network diagnostics. No shell execution."""
import concurrent.futures
import ipaddress as ip
import os
import re
import shlex
import socket
import ssl
import statistics
import subprocess
import time
import http.client
from datetime import datetime, timezone

import dns.resolver
import dns.reversename
import psutil

TYPES={"A","AAAA","MX","NS","TXT","CNAME","SOA","PTR","DS","DNSKEY","CAA","SRV"}

def allowed_networks():
    return [ip.ip_network(n.strip(),strict=False) for n in os.getenv(
        "NETFORGE_TARGETS","127.0.0.0/8,::1/128").split(",") if n.strip()]

def hostname(value):
    value=str(value).strip().rstrip(".")
    try:
        return str(ip.ip_address(value))
    except ValueError:
        pass
    if not value or len(value)>253 or not all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?",p) for p in value.split(".")):
        raise ValueError("Invalid ASCII host name or IP address")
    return value.lower()

def resolve(target):
    host=hostname(target)
    try:
        return host,[str(ip.ip_address(host))]
    except ValueError:
        pass
    resolver=dns.resolver.Resolver()
    resolver.lifetime=2
    addresses=[]
    if host=="localhost":
        return host,["127.0.0.1","::1"]
    for typ in ("A","AAAA"):
        try:
            addresses.extend(str(r.address) for r in resolver.resolve(host,typ,search=False))
        except dns.exception.DNSException:
            pass
    if not addresses:
        raise ValueError("Host could not be resolved")
    return host,list(dict.fromkeys(addresses))

def authorized(target):
    host,addresses=resolve(target)
    networks=allowed_networks()
    for a in addresses:
        address=ip.ip_address(a)
        if address.is_multicast or address.is_unspecified or address.is_link_local:
            continue
        if any(address.version==n.version and address in n for n in networks):
            return host,a
    raise ValueError("Target outside configured NETFORGE_TARGETS authorization scope")

def port(value):
    p=int(value)
    if not 1<=p<=65535:
        raise ValueError("Port must be 1–65535")
    return p

def lookup(target,typ):
    typ=typ.upper()
    if typ not in TYPES:
        raise ValueError("Unsupported DNS record type")
    if typ=="PTR":
        target=str(dns.reversename.from_address(str(ip.ip_address(target))))
    else:
        target=hostname(target)
    return dns_query(target,typ)

def dns_query(target,typ):
    resolver=dns.resolver.Resolver()
    resolver.lifetime=2
    start=time.monotonic()
    try:
        answer=resolver.resolve(target,typ,search=False)
        return {"type":typ,"records":[r.to_text() for r in answer],"ttl":answer.rrset.ttl,
                "ms":round((time.monotonic()-start)*1000,2),"status":"ok"}
    except dns.exception.DNSException as e:
        return {"type":typ,"records":[],"status":type(e).__name__}

def connect(address,p):
    start=time.monotonic()
    try:
        with socket.create_connection((address,p),timeout=1.5):
            return {"port":p,"reachable":True,"ms":round((time.monotonic()-start)*1000,2)}
    except OSError as e:
        return {"port":p,"reachable":False,"error":type(e).__name__,"ms":None}

def samples(address,p):
    data=[]
    for i in range(5):
        data.append({"time":datetime.now(timezone.utc).isoformat(),**connect(address,p)})
        if i<4:
            time.sleep(.25)
    times=[x["ms"] for x in data if x["reachable"]]
    return {"samples":data,"successful":len(times),"attempts":5,
            "mean_ms":round(statistics.mean(times),2) if times else None,
            "min_ms":min(times) if times else None,"max_ms":max(times) if times else None,
            "jitter_ms":round(statistics.mean(abs(b-a) for a,b in zip(times,times[1:])),2) if len(times)>1 else None}

def command(argv,timeout=12):
    result=subprocess.run(argv,capture_output=True,text=True,timeout=timeout,check=False)
    return {"exit_code":result.returncode,"output":(result.stdout+result.stderr)[:20000]}

def ping(address):
    result=command(["ping","-n","-c","4","-W","1","-w","7",address])
    text=result["output"]
    m=re.search(r"(\d+) packets transmitted, (\d+) (?:packets )?received",text)
    result["sent"]=int(m[1]) if m else None
    result["received"]=int(m[2]) if m else None
    result["loss_percent"]=round(100*(1-int(m[2])/int(m[1])),2) if m and int(m[1]) else None
    m=re.search(r"=\s*([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+)\s*ms",text)
    result["rtt_ms"]=dict(zip(("min","avg","max","mdev"),map(float,m.groups()))) if m else None
    return result

def tls(host,address,p):
    start=time.monotonic()
    try:
        with socket.create_connection((address,p),timeout=2) as raw:
            with ssl.create_default_context().wrap_socket(raw,server_hostname=host) as sock:
                cert=sock.getpeercert()
                expiry=ssl.cert_time_to_seconds(cert["notAfter"])
                return {"verified":True,"version":sock.version(),"cipher":sock.cipher()[0],
                        "subject":cert.get("subject"),"issuer":cert.get("issuer"),
                        "expires":cert.get("notAfter"),"days_remaining":int((expiry-time.time())/86400),
                        "ms":round((time.monotonic()-start)*1000,2)}
    except (OSError,ValueError) as e:
        return {"verified":False,"error":str(e)[:300]}

def headers(host,address,p,scheme):
    if scheme not in ("http","https"):
        raise ValueError("Use http or https")
    raw=socket.create_connection((address,p),timeout=2)
    try:
        if scheme=="https":
            raw=ssl.create_default_context().wrap_socket(raw,server_hostname=host)
        raw.settimeout(2)
        authority=f"[{host}]" if ":" in host else host
        raw.sendall(f"HEAD / HTTP/1.1\r\nHost: {authority}:{p}\r\nConnection: close\r\nUser-Agent: NetForge/0.1\r\n\r\n".encode("ascii"))
        response=http.client.HTTPResponse(raw)
        response.begin()
        values={k.lower():v[:1000] for k,v in response.getheaders() if k.lower() not in ("set-cookie","authorization")}
        return {"status":response.status,"reason":response.reason,"headers":values,
                "security_headers_present":{key:key in values for key in ("strict-transport-security","content-security-policy","x-content-type-options","x-frame-options")}}
    finally:
        raw.close()

def subnet(value):
    n=ip.ip_network(value,strict=False)
    usable=n.num_addresses if n.version==6 or n.prefixlen>=31 else n.num_addresses-2
    return {"network":str(n),"version":n.version,"prefix":n.prefixlen,"netmask":str(n.netmask),
            "wildcard":str(n.hostmask),"first":str(n.network_address),"last":str(n.broadcast_address),
            "total_addresses":str(n.num_addresses),"usable_ipv4_hosts":usable if n.version==4 else None}

def vlsm(value,hosts):
    n=ip.IPv4Network(value,strict=False)
    sizes=[int(x) for x in hosts.split(",")]
    if not 1<=len(sizes)<=32 or any(x<1 or x>2**30 for x in sizes):
        raise ValueError("Provide 1–32 positive host requirements")
    cursor=int(n.network_address)
    out=[]
    for count in sorted(sizes,reverse=True):
        block=1<<(count+1).bit_length()
        cursor=((cursor+block-1)//block)*block
        if cursor+block-1>int(n.broadcast_address):
            raise ValueError("Requirements do not fit")
        net=ip.IPv4Network((cursor,32-(block.bit_length()-1)))
        out.append({"requested_hosts":count,"network":str(net),"usable_hosts":block-2,
                    "first_host":str(net.network_address+1),"last_host":str(net.broadcast_address-1)})
        cursor+=block
    return out

def fast(target,p):
    host,address=authorized(target)
    checks={"tcp":lambda:connect(address,p),"latency":lambda:samples(address,p),
            "icmp":lambda:ping(address),"tls":lambda:tls(host,address,p)}
    result={"host":host,"address":address,"port":p,"checks":{}}
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
        futures={name:executor.submit(fn) for name,fn in checks.items()}
        for name,future in futures.items():
            try:
                result["checks"][name]=future.result()
            except Exception as e:
                result["checks"][name]={"error":type(e).__name__}
    c=result["checks"]
    findings=[]
    if not c["tcp"].get("reachable"):
        findings.append("TCP port did not accept a connection. Check listener, firewall and route.")
    loss=c["icmp"].get("loss_percent")
    if loss is not None and loss>0:
        findings.append("ICMP replies were missing. Filtering or rate limiting may also cause this.")
    jitter=c["latency"].get("jitter_ms")
    if jitter is not None and jitter>20:
        findings.append("TCP handshake latency varied. Investigate congestion or endpoint load.")
    if not c["tls"].get("verified"):
        findings.append("TLS verification did not succeed. The selected port may not offer TLS.")
    result["findings"]=findings or ["No issue detected by these limited checks."]
    return result

def run(tool,opts):
    target=opts.get("target","")
    if tool=="subnet":return subnet(target)
    if tool=="cidr":
        a,b=ip.ip_address(target),ip.ip_address(opts["end"])
        return {"networks":[str(n) for n in ip.summarize_address_range(a,b)]}
    if tool=="contains":return {"contains":ip.ip_address(opts["address"]) in ip.ip_network(target,strict=False)}
    if tool=="ip":
        a=ip.ip_address(target)
        return {"address":str(a),"version":a.version,"private":a.is_private,"global":a.is_global,
                "loopback":a.is_loopback,"multicast":a.is_multicast,"link_local":a.is_link_local,
                "reverse_name":a.reverse_pointer}
    if tool=="binary":
        a=ip.IPv4Address(target)
        return {"binary":".".join(f"{b:08b}" for b in a.packed),"hex":a.packed.hex(),"integer":int(a)}
    if tool=="vlsm":return {"allocations":vlsm(target,opts["hosts"])}
    if tool=="mac":
        raw=re.sub(r"[:-]","",target)
        if not re.fullmatch(r"[0-9A-Fa-f]{12}",raw):
            raise ValueError("Invalid MAC address")
        b=bytes.fromhex(raw)
        return {"normalized":b.hex(":"),"oui":b[:3].hex(":"),"multicast":bool(b[0]&1),"locally_administered":bool(b[0]&2)}
    if tool in {"dns","reverse","mx","spf","dmarc","records","dnssec"}:
        if tool=="reverse":return lookup(target,"PTR")
        if tool=="dmarc":return dns_query("_dmarc."+hostname(target),"TXT")
        if tool=="spf":
            result=lookup(target,"TXT")
            result["records"]=[r for r in result["records"] if r.lstrip('"').lower().startswith("v=spf1")]
            return result
        types={"mx":["MX"],"records":["A","AAAA","MX","NS","TXT","CNAME","SOA"],
               "dnssec":["DS","DNSKEY"],"dns":[opts.get("type","A")]}[tool]
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
            return {"answers":list(executor.map(lambda t:lookup(target,t),types))}
    if tool=="interfaces":
        stats=psutil.net_if_stats()
        return {name:{"up":stats[name].isup if name in stats else None,
                      "mtu":stats[name].mtu if name in stats else None,
                      "addresses":[{"family":str(a.family),"address":a.address,"netmask":a.netmask} for a in entries]}
                for name,entries in psutil.net_if_addrs().items()}
    if tool=="counters":return {k:v._asdict() for k,v in psutil.net_io_counters(pernic=True).items()}
    if tool=="gateway":return command(["ip","route","show"])
    if tool=="neighbors":return command(["ip","neigh","show"])
    if tool=="curl":
        from urllib.parse import urlsplit
        url=urlsplit(target)
        if url.scheme not in ("http","https") or not url.hostname or url.username or url.password or any(ord(c)<32 for c in target):
            raise ValueError("Provide an HTTP(S) URL without credentials")
        return {"command":"curl --head --max-time 10 -- "+shlex.quote(target),"shell":"POSIX"}
    if tool=="fast":return fast(target,port(opts.get("port","443")))
    host,address=authorized(target)
    if tool in {"ping","loss"}:return ping(address)
    if tool=="trace":return command(["traceroute","-n","-m","12","-q","1","-w","1",address],15)
    if tool=="ports":
        ports=list(dict.fromkeys(port(x.strip()) for x in opts["ports"].split(",")))
        if not 1<=len(ports)<=12:raise ValueError("Maximum 12 ports per check")
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as e:
            return {"address":address,"results":list(e.map(lambda p:connect(address,p),ports))}
    p=port(opts.get("port","443"))
    if tool=="tcp":return connect(address,p)
    if tool in {"latency","jitter","monitor"}:return samples(address,p)
    if tool=="tls":return tls(host,address,p)
    if tool=="http":return headers(host,address,p,opts.get("scheme","http"))
    raise ValueError("Unknown tool")
