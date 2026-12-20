import sys, json, time, socket, subprocess, http.client, datetime, secrets, csv, io, threading
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from collections import deque
from urllib.parse import urlsplit
role=sys.argv[1]
ips={'User':'10.10.20.10','Server':'10.10.10.10','Guest':'10.10.30.10'}
src=ips[role]
host='127.0.0.1:18716'
token=secrets.token_hex(20)
tests={'web':('Server','HTTP 80',{'Guest':'R01','User':'R06','Server':'Local'}[role])}
if role=='User':tests['tls']=('Server','TCP 443','R07')
for target,rule in {'User':[('Guest','R08')],'Guest':[('User','R02'),('Server','R01')],'Server':[('Guest','R04'),('User','R03')]}[role]:
 tests[target]=(target,'ICMP',rule)
history=deque(maxlen=100)
lock=threading.Lock()
def check(k):
 target,service,rule=tests[k];dst=ips[target]
 r=dict(utc=datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds'),source=src,sourcePort='',destination=dst,service=service,rule=rule,expected='Allow' if rule=='R06' else 'Local' if rule=='Local' else 'Block',observed='No result',ms=0)
 t=time.monotonic()
 try:
  if src+'/24' not in subprocess.check_output(['ip','-4','-br','addr','show','ens33'],text=True,timeout=2):raise ValueError('Check ens33 address')
  if service=='ICMP':
   a=subprocess.run(['ping','-n','-I',src,'-c','2','-W','1',dst],capture_output=True,timeout=5)
   r['observed']={0:'Reply received',1:'No reply'}.get(a.returncode,'Ping error')
  else:
   with socket.socket() as c:
    c.settimeout(4);c.bind((src,0));r['sourcePort']=c.getsockname()[1]
    c.connect((dst,80 if k=='web' else 443))
    r['observed']='TCP connected'
    if k=='web':
     c.sendall(b'GET / HTTP/1.0\r\nHost: 10.10.10.10\r\nCache-Control: no-cache\r\n\r\n')
     with http.client.HTTPResponse(c) as a:
      a.begin();r['observed']='HTTP '+str(a.status)
      if a.status==200 and b'Network Security Architecture' in a.read(65536):r['observed']='Success - HTTP 200'
 except TimeoutError:r['observed']='Timed out'
 except ConnectionRefusedError:r['observed']='Connection refused'
 except Exception as e:r['observed']=str(e)[:90]
 r['ms']=round(1000*(time.monotonic()-t));return r
page="""<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>Group 16 | Live tests</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#071522;color:#edf7ff;font:16px/1.5 system-ui}main{max-width:1050px;margin:auto;padding:28px 5%}header,.row{display:flex;align-items:center;justify-content:space-between;gap:14px;flex-wrap:wrap}header{padding-bottom:18px;border-bottom:1px solid #30485e;color:#70e6d6;letter-spacing:2px;font-weight:700;font-size:14px}h1{font-size:clamp(28px,4vw,42px);margin:22px 0 0}p{color:#b6ccdf;margin:6px 0 18px}section{background:#112940;border:1px solid #35506a;border-radius:17px;padding:22px;margin:18px 0}button,a{font:600 15px system-ui;color:white;background:#17344f;border:1px solid #4a718c;padding:12px 16px;border-radius:9px;cursor:pointer;text-decoration:none}button:first-child{background:#68e5d1;color:#072032}button:hover,a:hover{outline:2px solid white}button:disabled{opacity:.5}#buttons{display:flex;gap:9px;flex-wrap:wrap}#result{font-size:30px;font-weight:700;margin:15px 0 3px}small,code{color:#a6c7e6}table{border-collapse:collapse;width:100%;text-align:left;white-space:nowrap;font-size:14px}td,th{padding:10px;border-bottom:1px solid #324861}th{color:#8edccd}#note{color:#ffe0a7}h2{font-size:20px}
</style><main><header>GROUP 16 &nbsp; / &nbsp; NETWORK SECURITY <span>LOCAL TEST CONSOLE</span></header>
<h1>ROLE VM &nbsp; <code>SRC</code></h1><p>Each test runs from this Ubuntu machine. The website is hosted on Server at 10.10.10.10.</p>
<div id=buttons></div><section aria-live=polite><div class=row><b id=route></b><small id=policy></small></div><div id=result>Ready to test</div><div id=details></div><p id=note></p><small>For firewall evidence, use OPNsense on User → Firewall → Log Files → Live View. Match the addresses, protocol, port and rule.</small></section>
<div class=row><h2>Recent tests on this VM</h2><a href=/results.csv>Export CSV</a></div><div style="overflow:auto"><table><thead><tr><th>Time UTC</th><th>Target</th><th>Service</th><th>Expected</th><th>Observed</th><th>Time</th></tr></thead><tbody id=rows></tbody></table></div><p>History keeps the latest 100 checks until the local service stops. Export before signing out.</p></main>
<script>
const tests=TESTS,ips=IPS,$=id=>document.getElementById(id);
function show(k){let [target,svc,rule]=tests[k];$('route').textContent='ROLE → '+target+'   /   '+ips[target]+'   /   '+svc;$('policy').textContent=rule==='Local'?'Local service only':'Expected '+(rule==='R06'?'allow':'block')+' · '+rule}
function table(data){$('rows').replaceChildren();for(let r of data){let tr=$('rows').insertRow();for(let x of [r.utc.slice(11,19),r.destination,r.service,r.expected+' '+(r.rule==='Local'?'':r.rule),r.observed,r.ms+' ms'])tr.insertCell().textContent=x}}
for(let k in tests){let b=document.createElement('button');b.textContent=k==='web'?'Test server website':k==='tls'?'Test server TCP 443':'Ping '+k;b.onclick=async()=>{
show(k);document.querySelectorAll('button').forEach(x=>x.disabled=true);$('result').style.color='white';$('result').textContent='Testing…';$('details').textContent='';$('note').textContent='';
try{let res=await fetch('/test/'+k,{method:'POST',headers:{'X-Lab':'TOKEN'}});if(!res.ok)throw Error();let data=await res.json(),r=data[0];table(data);let ok=r.observed.startsWith('Success'),quiet=['No reply','Timed out'].includes(r.observed);
$('result').textContent=r.observed;$('result').style.color=ok&&r.expected!=='Block'?'#67ebcb':'#ffc078';
$('details').textContent=r.utc+'  ·  '+r.ms+' ms  ·  Source '+r.source+(r.sourcePort?':'+r.sourcePort:'');
$('note').textContent=r.expected==='Local'?'This request stays on Server. It does not test the firewall.':quiet?'No response. Confirm the cause in Live View before claiming a block.':ok&&r.expected==='Allow'?'Portal content received. Look for R06 in Live View.':r.expected==='Block'?'Check the service and firewall log. This result does not confirm a block.':'Check the server process and firewall log.';
}catch{$('result').textContent='Local test unavailable. Reload this page.'}finally{document.querySelectorAll('button').forEach(x=>x.disabled=false)}};$('buttons').append(b)}
show('web');fetch('/history').then(r=>r.json()).then(table)
</script>""".replace('ROLE',role).replace('SRC',src).replace('TESTS',json.dumps(tests)).replace('IPS',json.dumps(ips)).replace('TOKEN',token)
class Handler(BaseHTTPRequestHandler):
 def output(self,data,mime='application/json'):
  a=data.encode();self.send_response(200);self.send_header('Content-Type',mime);self.send_header('Content-Length',str(len(a)));self.send_header('Cache-Control','no-store');self.send_header('X-Frame-Options','DENY')
  if mime=='text/csv':self.send_header('Content-Disposition','attachment; filename="'+role+'-tests.csv"')
  self.end_headers();self.wfile.write(a)
 def do_GET(self):
  if self.headers.get('Host')!=host:return self.send_error(403)
  if self.path=='/':return self.output(page,'text/html; charset=utf-8')
  with lock:data=list(history)
  if self.path=='/history':return self.output(json.dumps(data))
  if self.path=='/results.csv':
   f=io.StringIO();w=csv.DictWriter(f,fieldnames='utc source sourcePort destination service rule expected observed ms'.split());w.writeheader();w.writerows(data);return self.output(f.getvalue(),'text/csv')
  self.send_error(404)
 def do_POST(self):
  k=self.path.removeprefix('/test/')
  if self.headers.get('Host')!=host or self.headers.get('X-Lab')!=token or self.path!='/test/'+k or k not in tests:return self.send_error(403)
  with lock:history.appendleft(check(k));data=list(history)
  self.output(json.dumps(data))
if __name__=='__main__':ThreadingHTTPServer(('127.0.0.1',18716),Handler).serve_forever()
