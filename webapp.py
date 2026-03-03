from flask import Flask, request, render_template_string
import scanner
from urllib.parse import urlparse

app = Flask(__name__)

HTML = """
<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>Beginner Scanner Web UI</title>
  <style>
    body { font-family: Arial, sans-serif; margin: 20px; max-width: 980px; }
    .card { border: 1px solid #ddd; border-radius: 10px; padding: 14px; margin-bottom: 14px; }
    input, textarea { width: 100%; padding: 8px; margin-top: 6px; }
    button { padding: 10px 14px; cursor: pointer; }
    pre { background: #f5f5f5; padding: 12px; border-radius: 10px; overflow-x: auto; }
    label { font-weight: 600; }
  </style>
</head>
<body>
  <h1>Beginner Network + Website Scanner</h1>

  <div class="card">
    <h2>Network Port Scan</h2>
    <form method="post" action="/network">
      <label>Target (IP, Hostname, or CIDR)</label>
      <input name="target" value="{{net_target}}" placeholder="127.0.0.1 or 192.168.1.0/24">
      <label>Ports</label>
      <input name="ports" value="{{net_ports}}" placeholder="80 or 22,80,443 or 1-1024">
      <label>Timeout (seconds)</label>
      <input name="timeout" value="{{net_timeout}}">
      <label>Workers</label>
      <input name="workers" value="{{net_workers}}">
      <label><input type="checkbox" name="allow_public" {% if net_allow_public %}checked{% endif %}> Allow public targets (only with permission)</label>
      <br><br>
      <button type="submit">Run Network Scan</button>
    </form>
    {% if net_result %}
      <h3>Result</h3>
      <pre>{{net_result}}</pre>
    {% endif %}
  </div>

  <div class="card">
    <h2>Website Scan</h2>
    <form method="post" action="/website">
      <label>Website URL</label>
      <input name="url" value="{{web_url}}" placeholder="http://127.0.0.1 or https://example.com">
      <label>Timeout (seconds)</label>
      <input name="timeout" value="{{web_timeout}}">
      <label><input type="checkbox" name="no_tls_verify" {% if web_no_tls_verify %}checked{% endif %}> Disable TLS verification (lab only)</label>
      <br>
      <label><input type="checkbox" name="allow_public" {% if web_allow_public %}checked{% endif %}> Allow public targets (only with permission)</label>
      <br><br>
      <button type="submit">Run Website Scan</button>
    </form>
    {% if web_result %}
      <h3>Result</h3>
      <pre>{{web_result}}</pre>
    {% endif %}
  </div>

  <p><b>Ethics:</b> Scan only systems you own or have explicit permission to test.</p>
</body>
</html>
"""

def block_public(host: str, allow_public: bool) -> bool:
    if allow_public:
        return False
    return not scanner.is_private_or_localhost(host)

@app.get("/")
def home():
    return render_template_string(
        HTML,
        net_target="127.0.0.1",
        net_ports="22,80,443",
        net_timeout="1.0",
        net_workers="200",
        net_allow_public=False,
        net_result=None,
        web_url="http://127.0.0.1",
        web_timeout="2.0",
        web_no_tls_verify=False,
        web_allow_public=False,
        web_result=None
    )

@app.post("/network")
def network():
    target = request.form.get("target", "").strip()
    ports_str = request.form.get("ports", "").strip()
    timeout = float(request.form.get("timeout", "1.0"))
    workers = int(request.form.get("workers", "200"))
    allow_public = bool(request.form.get("allow_public"))

    targets = scanner.expand_targets(target)
    if not allow_public:
        for t in targets:
            if not scanner.is_private_or_localhost(t):
                return render_template_string(
                    HTML,
                    net_target=target, net_ports=ports_str, net_timeout=str(timeout), net_workers=str(workers),
                    net_allow_public=allow_public,
                    net_result="Safety block: public scanning disabled.",
                    web_url="http://127.0.0.1", web_timeout="2.0", web_no_tls_verify=False, web_allow_public=False,
                    web_result=None
                )

    ports = scanner.parse_ports(ports_str)
    report = {"network_scan": []}
    for host in targets:
        report["network_scan"].append(scanner.scan_host_ports(host, ports, timeout=timeout, workers=workers))

    return render_template_string(
        HTML,
        net_target=target, net_ports=ports_str, net_timeout=str(timeout), net_workers=str(workers),
        net_allow_public=allow_public,
        net_result=scanner.json.dumps(report, indent=2, ensure_ascii=False),
        web_url="http://127.0.0.1", web_timeout="2.0", web_no_tls_verify=False, web_allow_public=False,
        web_result=None
    )

@app.post("/website")
def website():
    url = request.form.get("url", "").strip()
    timeout = float(request.form.get("timeout", "2.0"))
    no_tls_verify = bool(request.form.get("no_tls_verify"))
    allow_public = bool(request.form.get("allow_public"))

    parsed = urlparse(url if url.startswith("http") else "http://" + url)
    host = parsed.hostname or ""
    if host and block_public(host, allow_public):
        web_result = "Safety block: website appears public, public scanning disabled."
    else:
        web_result = scanner.scan_website(
            url,
            timeout=max(timeout, 2.0),
            user_agent="EduScanner-Web/1.0 (+educational use)",
            verify_tls=(not no_tls_verify),
        )
        web_result = scanner.json.dumps(web_result, indent=2, ensure_ascii=False)

    return render_template_string(
        HTML,
        net_target="127.0.0.1", net_ports="22,80,443", net_timeout="1.0", net_workers="200",
        net_allow_public=False,
        net_result=None,
        web_url=url, web_timeout=str(timeout), web_no_tls_verify=no_tls_verify, web_allow_public=allow_public,
        web_result=web_result
    )

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
