"""Local web dashboard for portscanner v2.  Run: python dashboard.py"""
import json
import socket
import webbrowser
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from scanner.core import scan_range
from scanner.scope import check_scope

HOST, PORT = "127.0.0.1", 8765

PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>portscanner v2</title>
<style>
:root{color-scheme:light;--bg:#e9eef2;--panel:#fff;--ink:#142433;--mute:#566878;--line:#c5d1da;--cell:#d3dde5;--open:#0a7f5a;--act:#1d4ed8;--bad:#b42318}
@media(prefers-color-scheme:dark){:root{color-scheme:dark;--bg:#0f1b26;--panel:#172735;--ink:#e6eef4;--mute:#9db0c0;--line:#2c4254;--cell:#24394a;--open:#35d39a;--act:#7aa2ff;--bad:#ff8a80}}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,sans-serif}
main{max-width:900px;margin:auto;padding:24px 16px}
h1{font:700 1.6rem ui-monospace,Consolas,monospace;margin:0 0 16px}
h2{font-size:1.05rem;margin:28px 0 8px}
form{display:flex;flex-wrap:wrap;gap:12px;align-items:end}
label{display:grid;gap:4px;font-size:.9rem;color:var(--mute)}
input,button{font:inherit;padding:8px 10px;border:1px solid var(--line);border-radius:4px;background:var(--panel);color:var(--ink)}
input[type=number]{width:7em}
.ok{display:flex;gap:8px;align-items:center;width:100%}
button{cursor:pointer}
button.go{background:var(--act);border-color:var(--act);color:var(--bg);font-weight:600}
button:disabled{opacity:.5;cursor:default}
:focus-visible{outline:3px solid var(--act);outline-offset:2px}
#status{margin:16px 0 8px;min-height:1.5em}
#map{display:flex;flex-wrap:wrap;gap:2px}
#map i{width:10px;height:10px;background:var(--cell)}
#map i.done{background:var(--mute)}
#map i.open{background:var(--open)}
table{width:100%;border-collapse:collapse;background:var(--panel)}
th,td{text-align:left;padding:8px 12px;border-bottom:1px solid var(--line)}
td:first-child{font-family:ui-monospace,Consolas,monospace;color:var(--open);font-weight:700}
</style></head><body><main>
<h1>portscanner v2</h1>
<form id="f">
<label>Target host or IP<input id="host" required value="127.0.0.1"></label>
<label>Start port<input id="start" type="number" min="1" max="65535" value="1" required></label>
<label>End port<input id="end" type="number" min="1" max="65535" value="1024" required></label>
<label class="ok"><input id="ok" type="checkbox" required>I own this target or have written permission to scan it</label>
<button class="go" id="go">Start scan</button>
<button type="button" id="stop" disabled>Stop scan</button>
<button type="button" id="save" disabled>Export JSON</button>
</form>
<p id="status" role="status">Enter a target and start a scan.</p>
<div id="map" aria-hidden="true"></div>
<h2>Open ports</h2>
<table><thead><tr><th>Port</th><th>Service (usual name)</th></tr></thead><tbody id="rows"></tbody></table>
</main>
<script>
const $=id=>document.getElementById(id);
let stopped=false,report=null;
$("stop").onclick=()=>{stopped=true};
$("save").onclick=()=>{
  const a=document.createElement("a");
  a.href=URL.createObjectURL(new Blob([JSON.stringify(report,null,2)],{type:"application/json"}));
  a.download="scan-report.json";a.click();
};
$("f").onsubmit=async e=>{
  e.preventDefault();
  const host=$("host").value.trim(),start=+$("start").value,end=+$("end").value;
  if(start>end){$("status").textContent="Start port must be less than or equal to end port.";return}
  if(end-start+1>1024){$("status").textContent="Scan at most 1024 ports at a time.";return}
  stopped=false;$("go").disabled=true;$("stop").disabled=false;$("save").disabled=true;
  $("rows").innerHTML="";$("map").innerHTML="";
  const total=end-start+1,per=Math.ceil(total/1024);
  for(let i=0;i<Math.ceil(total/per);i++){
    const c=document.createElement("i");
    c.title="Ports "+(start+i*per)+"-"+Math.min(end,start+(i+1)*per-1);
    $("map").append(c);
  }
  report={host,start,end,scanned_to:start-1,started:new Date().toISOString(),open:[]};
  try{
    for(let p=start;p<=end&&!stopped;p+=100){
      const q=Math.min(end,p+99);
      $("status").textContent="Scanning "+host+": ports "+p+" to "+q+"…";
      const r=await fetch("/scan",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({host,start:p,end:q})});
      const d=await r.json();
      if(!r.ok)throw new Error(d.error);
      const cells=$("map").children;
      for(let n=p;n<=q;n++)cells[Math.floor((n-start)/per)].classList.add("done");
      for(const o of d.open){
        report.open.push(o);
        cells[Math.floor((o.port-start)/per)].classList.add("open");
        const tr=$("rows").insertRow();
        tr.insertCell().textContent=o.port;
        tr.insertCell().textContent=o.service;
      }
      report.scanned_to=q;
    }
    $("status").textContent=(stopped?"Scan stopped":"Scan complete")+". "+report.open.length+" open port(s) found up to port "+report.scanned_to+".";
  }catch(err){$("status").textContent="Scan failed: "+err.message}
  $("go").disabled=false;$("stop").disabled=true;$("save").disabled=false;
};
</script></body></html>"""


def service_name(port):
    try:
        return socket.getservbyport(port)
    except OSError:
        return "unknown"


def scan_parallel(host, start, end):
    # One scan_range call per port, up to 100 at the same time
    with ThreadPoolExecutor(max_workers=100) as pool:
        results = pool.map(lambda p: scan_range(host, p, p), range(start, end + 1))
        return [port for found in results for port in found]


class Handler(BaseHTTPRequestHandler):
    def send(self, code, body, kind="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", f"{kind}; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def local_request(self):
        # Rejects DNS-rebinding requests aimed at this local server
        return self.headers.get("Host") in (f"{HOST}:{PORT}", f"localhost:{PORT}")

    def do_GET(self):
        if self.local_request() and self.path == "/":
            self.send(200, PAGE, "text/html")
        else:
            self.send(404, "{}")

    def do_POST(self):
        # Requiring JSON stops other websites from silently starting scans
        if (not self.local_request() or self.path != "/scan"
                or self.headers.get("Content-Type") != "application/json"):
            return self.send(403, json.dumps({"error": "Request refused."}))
        try:
            req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            host, start, end = str(req["host"]), int(req["start"]), int(req["end"])
            if not 1 <= start <= end <= 65535:
                raise ValueError("Ports must be between 1 and 65535.")
            host = check_scope(host)
            found = [{"port": p, "service": service_name(p)}
                     for p in scan_parallel(host, start, end)]
            self.send(200, json.dumps({"open": found}))
        except socket.gaierror:
            self.send(400, json.dumps({"error": "Host name could not be resolved."}))
        except (ValueError, KeyError, TypeError, OSError) as exc:
            self.send(400, json.dumps({"error": str(exc)}))

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    url = f"http://{HOST}:{PORT}"
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"Dashboard running at {url} (Ctrl+C to quit)")
    webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.server_close()
