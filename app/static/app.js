'use strict';
const $=id=>document.getElementById(id);
let catalog=[],category='All',active=null,report=null,busy=false,view='findings';
let liveTimer=null,liveGeneration=0,liveRows=[],liveLast=null;
const history=[],dialog=$('dialog');
function el(tag,text,cls){const n=document.createElement(tag);n.textContent=text;if(cls)n.className=cls;return n;}
function choose(cat){category=cat;render();}
$('all').onclick=()=>choose('All');
function render(){
 const q=$('search').value.toLowerCase().trim();
 const items=catalog.filter(t=>(category==='All'||t.category===category)&&[t.name,t.description,t.category].join(' ').toLowerCase().includes(q));
 $('heading').textContent=category==='All'?'All tools':category;
 $('count').textContent=items.length+' tools';
 $('grid').replaceChildren(...items.map(t=>{const b=el('button','','tool');b.append(el('span',t.name.split(' ').map(w=>w[0]).join('').slice(0,3).toUpperCase(),'glyph'),el('strong',t.name),el('p',t.description));b.onclick=()=>open(t);return b;}));
 $('nav').replaceChildren(...[...new Set(catalog.map(t=>t.category))].map(c=>{const b=el('button',c,category===c?'selected':'');b.onclick=()=>choose(c);return b;}));
 $('all').classList.toggle('selected',category==='All');
}
function open(t){stopLive();active=t;report=null;$('form').reset();$('title').textContent=t.name;$('desc').textContent=t.description;$('status').textContent='';$('result').hidden=true;$('export').hidden=true;$('visual').replaceChildren();$('tabs').replaceChildren();$('table').replaceChildren();$('filterlabel').hidden=true;$('filefield').hidden=!['pcap','http-objects'].includes(t.id);$('file').required=['pcap','http-objects'].includes(t.id);$('stop-live').hidden=true;$('alerts').hidden=t.id!=='live';
 $('fields').replaceChildren(...t.fields.map(f=>{const label=el('label',f.label);const i=document.createElement(t.id==='ai-diagnose'?'textarea':'input');i.name=f.key;i.value=f.value;i.required=true;label.append(i);return label;}));dialog.showModal();}
function metric(label,value){const d=el('div','','metric');d.append(el('small',label),el('strong',String(value??'N/A')));return d;}
function visualize(data){
 const metrics=el('div','','metrics');
 if(data.checks){const c=data.checks;metrics.append(metric('TCP',c.tcp?.reachable?'Reachable':'Unavailable'),metric('Mean TCP',c.latency?.mean_ms==null?'N/A':c.latency.mean_ms+' ms'),metric('ICMP loss',c.icmp?.loss_percent==null?'N/A':c.icmp.loss_percent+'%'),metric('TLS',c.tls?.verified?'Verified':'Not verified'));}
 if(data.summary){const s=data.summary;metrics.append(metric('Packets',s.packets),metric('Bytes',s.captured_frame_bytes),metric('Duration',s.duration_seconds+' s'),metric('Findings',data.findings.length));}
 if(data.samples){metrics.append(metric('Mean TCP',data.mean_ms==null?'N/A':data.mean_ms+' ms'),metric('Jitter',data.jitter_ms==null?'N/A':data.jitter_ms+' ms'),metric('Success',data.successful+'/'+data.attempts));}
 if(data.download_mbps!==undefined){metrics.append(metric('Download',data.download_mbps+' Mbps'),metric('Upload',data.upload_mbps+' Mbps'));}
 $('visual').replaceChildren(metrics);
 if(data.protocols){for(const {protocol,packets} of data.protocols){const row=el('div','','barrow');const p=document.createElement('progress');p.max=data.summary.packets||1;p.value=packets;row.append(el('span',protocol),p,el('span',String(packets)));$('visual').append(row);}}
}
const views=[['findings','Findings'],['graph','Network graph'],['hosts','Hosts'],['connections','Connections'],['flows','Flows'],['timeline','Timeline'],['open_ports','Observed ports'],['dns','DNS'],['tls','TLS'],['http','HTTP'],['files','File metadata'],['arp','ARP'],['ethernet','Ethernet'],['wifi','Wi-Fi'],['wifi_aps','Wi-Fi access points'],['tcp_streams','TCP stream coverage'],['discovery','Discovery & services'],['tcp_events','TCP events'],['plaintext_protocol_risk','Exposure indicators'],['packets','Packets']];
function svgNode(tag,attrs){const n=document.createElementNS('http://www.w3.org/2000/svg',tag);for(const [k,v] of Object.entries(attrs))n.setAttribute(k,v);return n;}
function graph(data){
 const hostList=data.hosts.slice(0,40), positions=new Map(),svg=svgNode('svg',{viewBox:'0 0 800 440',role:'img','aria-label':'Network topology'});
 hostList.forEach((h,i)=>{const a=2*Math.PI*i/hostList.length;positions.set(h.address,[400+300*Math.cos(a),220+170*Math.sin(a)]);});
 for(const c of data.connections){const a=positions.get(c.source),b=positions.get(c.destination);if(a&&b)svg.append(svgNode('line',{x1:a[0],y1:a[1],x2:b[0],y2:b[1],stroke:'#426e87','stroke-opacity':'.55','stroke-width':Math.min(5,1+Math.log10(Math.max(1,c.bytes))/2)}));}
 for(const h of hostList){const [x,y]=positions.get(h.address);const c=svgNode('circle',{cx:x,cy:y,r:5,fill:'#62dbd4'});const title=svgNode('title',{});title.textContent=h.address+' | '+h.bytes+' bytes';c.append(title);const t=svgNode('text',{x:x+7,y:y-6,fill:'#d7e8f8','font-size':'10'});t.textContent=h.address;svg.append(c,t);}
 $('table').append(el('p','Top 40 hosts by observed frame bytes. Edges represent captured communication.'),svg);
}
function displayView(){
 $('table').replaceChildren();$('result').hidden=true;
 const data=report?.data;if(!data)return;
 $('tabs').replaceChildren(...views.map(([key,label])=>{const b=el('button',label,key===view?'selected':'');b.type='button';b.onclick=()=>{view=key;$('filter').value='';displayView();};return b;}));
 $('filterlabel').hidden=view==='graph';
 if(view==='graph'){graph(data);return;}
 const rows=data[view]||[];const query=$('filter').value.toLowerCase();const found=rows.filter(r=>JSON.stringify(r).toLowerCase().includes(query));
 $('table').append(el('p',found.length+' rows · showing up to 200'));
 if(!found.length)return;
 const keys=[...new Set(found.slice(0,200).flatMap(Object.keys))],wrap=el('div','','tablewrap'),table=el('table',''),head=el('thead',''),hr=el('tr','');
 keys.forEach(k=>hr.append(el('th',k.replaceAll('_',' '))));head.append(hr);table.append(head);const tbody=el('tbody','');
 for(const r of found.slice(0,200)){const tr=el('tr','');for(const k of keys)tr.append(el('td',typeof r[k]==='object'?JSON.stringify(r[k]):String(r[k]??'')));tbody.append(tr);}table.append(tbody);wrap.append(table);$('table').append(wrap);
}
function show(data){report={tool:active.name,time:new Date().toISOString(),data};$('result').textContent=JSON.stringify(data,null,2);$('export').hidden=false;visualize(data);if(data.summary&&data.hosts){view='findings';displayView();}else{$('result').hidden=false;}}
function historyView(){$('history').replaceChildren(...(history.length?history.map(h=>{const r=el('div','','report');const info=el('div',h.tool);info.append(el('span',' · '+new Date(h.time).toLocaleTimeString()));const b=el('button','View');b.onclick=()=>{open(catalog.find(t=>t.name===h.tool));show(h.data);};r.append(info,b);return r;}):[el('p','No reports in this session.') ]));}
async function request(path,body,json=true){const headers={'X-NetForge':'1'};if(json)headers['Content-Type']='application/json';const r=await fetch(path,{method:'POST',headers,body:json?JSON.stringify(body):body});if(!r.ok){const e=await r.json().catch(()=>({detail:'Request rejected'}));throw Error(typeof e.detail==='string'?e.detail:'Request failed');}return r.json();}
async function speed(){let start=performance.now();const r=await fetch('/api/speed',{cache:'no-store'});if(!r.ok)throw Error('Download failed');const data=await r.arrayBuffer();const download=8*data.byteLength/Math.max(1,performance.now()-start)/1000;start=performance.now();const up=await request('/api/speed',data,false);return {download_mbps:+download.toFixed(2),upload_mbps:+(8*up.bytes/Math.max(1,performance.now()-start)/1000).toFixed(2),note:'Browser-to-NetForge server throughput; not ISP speed.'};}
$('form').onsubmit=async e=>{e.preventDefault();if(busy)return;busy=true;$('run').disabled=true;$('status').textContent='Running diagnostic…';try{let data;if(active.id==='live'){startLive();return;}if(active.id==='http-objects'){const form=new FormData();form.append('file',$('file').files[0]);const r=await fetch('/api/http-objects',{method:'POST',headers:{'X-NetForge':'1'},body:form});if(!r.ok)throw Error('Recovery failed');const blob=await r.blob();const url=URL.createObjectURL(blob);const a=document.createElement('a');a.href=url;a.download='http-objects.zip';a.click();setTimeout(()=>URL.revokeObjectURL(url),2000);$('status').textContent='Recovered '+r.headers.get('X-Recovered-Count')+' recognized objects. Inspect offline.';return;}if(active.id==='pcap'){const form=new FormData();form.append('file',$('file').files[0]);data=await request('/api/pcap',form,false);}else if(active.id==='speed')data=await speed();else data=await request('/api/run/'+active.id,{options:Object.fromEntries([...$('fields').querySelectorAll('input,textarea')].map(i=>[i.name,i.value]))});show(data);history.unshift(report);history.splice(10);historyView();$('status').textContent='Complete';}catch(e){$('status').textContent=e.message;}finally{busy=false;$('run').disabled=false;}};
$('export').onclick=()=>{if(!report)return;const url=URL.createObjectURL(new Blob([JSON.stringify(report,null,2)],{type:'application/json'}));const a=document.createElement('a');a.href=url;a.download='netforge-report.json';a.click();setTimeout(()=>URL.revokeObjectURL(url),2000);};
$('close').onclick=()=>{if(!busy){stopLive();dialog.close();}};dialog.addEventListener('cancel',e=>{if(busy)e.preventDefault();else stopLive();});
$('clear').onclick=()=>{history.length=0;historyView();};$('search').oninput=render;$('filter').oninput=displayView;
$('quick').onclick=()=>{const t=catalog.find(t=>t.id==='fast');if(t)open(t);};$('capture').onclick=()=>{const t=catalog.find(t=>t.id==='pcap');if(t)open(t);};
Promise.all([fetch('/api/tools').then(r=>r.json()),fetch('/api/scope').then(r=>r.json())]).then(([tools,scope])=>{catalog=tools;$('scope').textContent='Active scope: '+scope.networks.join(', ');render();historyView();}).catch(e=>$('grid').textContent=e.message);

function stopLive(){liveGeneration++;if(liveTimer!==null)clearTimeout(liveTimer);liveTimer=null;$('stop-live').hidden=true;}
$('stop-live').onclick=()=>{stopLive();$('status').textContent='Monitoring stopped.';};
$('alerts').onclick=async()=>{if('Notification' in window){const p=await Notification.requestPermission();$('status').textContent='Desktop alerts: '+p;}else $('status').textContent='Desktop notifications unavailable. In-app alerts remain active.';};
function startLive(){
 stopLive();const generation=liveGeneration;
 const options=Object.fromEntries([...$('fields').querySelectorAll('input')].map(i=>[i.name,i.value]));
 const interval=Number(options.interval);
 if(!Number.isInteger(interval)||interval<5||interval>60){$('status').textContent='Interval must be 5–60 seconds.';return;}
 liveRows=[];liveLast=null;$('stop-live').hidden=false;const started=Date.now();
 async function tick(){
   if(generation!==liveGeneration)return;
   try{
     const sample=await request('/api/run/live',{options});if(generation!==liveGeneration)return;
     const row={...sample,time:new Date().toISOString()};liveRows.push(row);if(liveRows.length>360)liveRows.shift();
     const change=liveLast!==null&&liveLast!==sample.reachable;liveLast=sample.reachable;
     if(change&&'Notification' in window&&Notification.permission==='granted'){try{new Notification('NetForge service status',{body:sample.reachable?'Service recovered':'Service unavailable'});}catch{}}
     const times=liveRows.filter(r=>r.reachable).map(r=>r.ms);
     show({samples:liveRows,successful:times.length,attempts:liveRows.length,mean_ms:times.length?+(times.reduce((a,b)=>a+b,0)/times.length).toFixed(2):null,jitter_ms:null,latest:row});
     $('status').textContent=(sample.reachable?'Reachable':'Unavailable')+(change?' — state changed!':'')+' · '+row.time;
   }catch(e){if(generation===liveGeneration)$('status').textContent=e.message;}
   if(generation===liveGeneration&&Date.now()-started<3600000)liveTimer=setTimeout(tick,interval*1000);
   else if(generation===liveGeneration){stopLive();$('status').textContent='One-hour monitoring session ended.';}
 }
 tick();
}
