"""Fast invariant shield for NetPulse (Go 1.26 core & modularity, suite rapida -short), kreiger2 style."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Tuple

ROOT = Path(__file__).resolve().parent.parent
GO_FUNC_RE = re.compile(r"^func\s+(?:\([^)]*\)\s*)?([A-Za-z0-9_]+)\s*\(")


def measure_go_metrics() -> Dict[str, object]:
    all_go: List[Path] = []
    for base in ("cmd", "internal"):
        bp = ROOT / base
        if bp.exists():
            all_go.extend(sorted(bp.rglob("*.go")))

    prod_files = [p for p in all_go if not p.name.endswith("_test.go")]
    test_files = [p for p in all_go if p.name.endswith("_test.go")]

    functions: List[Tuple[str, int]] = []
    total_lines = 0
    for fp in prod_files:
        lines = fp.read_text(encoding="utf-8").splitlines()
        total_lines += len(lines)
        i = 0
        while i < len(lines):
            m = GO_FUNC_RE.match(lines[i])
            if m and "{" in lines[i]:
                fn_name = m.group(1)
                depth = lines[i].count("{") - lines[i].count("}")
                start = i + 1
                j = i + 1
                while j < len(lines) and depth > 0:
                    depth += lines[j].count("{") - lines[j].count("}")
                    j += 1
                functions.append((f"{fp.name}:{fn_name}", j - start + 1))
                i = j
                continue
            i += 1

    functions.sort(key=lambda item: item[1], reverse=True)
    over_120 = [f for f in functions if f[1] > 120]
    test_lines = sum(len(p.read_text(encoding="utf-8", errors="ignore").splitlines()) for p in test_files)
    return {
        "moduleCount": len(prod_files),
        "totalLines": total_lines,
        "totalFunctions": len(functions),
        "functionsOver120Lines": over_120,
        "over120Count": len(over_120),
        "maxFunctionLines": functions[0][1] if functions else 0,
        "largest5": functions[:5],
        "testFilesCount": len(test_files),
        "testLines": test_lines,
    }


def check_go_toolchain() -> None:
    if not (ROOT / "go.mod").exists():
        raise AssertionError("Missing go.mod in repository root")
    # Suite rapida y determinista: -short omite los pasos que escanean el host real (WMI/AV,
    # persistencia, sockets/ARP, ping/DoH/bufferbloat). La suite completa se corre sin -short.
    test_cmd = ["go", "test", "-short", "-count=1", "./..."]
    for label, cmd in (
        ("go vet ./...", ["go", "vet", "./..."]),
        ("go build ./...", ["go", "build", "./..."]),
        (" ".join(test_cmd), test_cmd),
    ):
        res = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
        assert res.returncode == 0, f"{label} failed:\n{res.stdout}\n{res.stderr}"
        print(f"[OK] {label}")


def load_real_pac_js(socks_ep: str = "127.0.0.1:1080") -> str:
    socks_go = ROOT / "internal" / "proxy" / "socks5.go"
    assert socks_go.exists(), "Missing internal/proxy/socks5.go"
    src = socks_go.read_text(encoding="utf-8")
    m = re.search(
        r"func\s+BuildPACScript\b.*?return\s+fmt\.Sprintf\(`(.*?)`\s*,\s*ep\s*,\s*ep\s*\)",
        src,
        re.S,
    )
    assert m, "Could not extract BuildPACScript JS template from internal/proxy/socks5.go"
    template = m.group(1)
    assert template.count("%s") == 2 and "function FindProxyForURL" in template, (
        "Unexpected BuildPACScript template structure in internal/proxy/socks5.go"
    )
    return template % (socks_ep, socks_ep)


def check_web_and_pac_js() -> None:
    app_js = ROOT / "internal" / "app" / "web" / "app.js"
    index_html = ROOT / "internal" / "app" / "web" / "index.html"
    if not app_js.exists() or not index_html.exists():
        return
    html_text = index_html.read_text(encoding="utf-8")
    js_text = app_js.read_text(encoding="utf-8")
    missing = [m for m in re.findall(r'byId\("([A-Za-z0-9_-]+)"\)', js_text) if f'id="{m}"' not in html_text]
    assert not missing, f"Missing DOM IDs referenced in app.js: {missing}"
    assert 'id="causalError" role="alert"' in html_text, "Missing accessible #causalError alert region"
    assert ".card{min-width:0" in html_text and "grid-template-columns:minmax(0,1fr)" in html_text, "Missing mobile overflow containment CSS"
    assert 'class="table-wrap"' in html_text, "Missing scrollable table wrapper for narrow viewports"
    if shutil.which("node"):
        res = subprocess.run(["node", "--check", str(app_js)], capture_output=True, text=True)
        assert res.returncode == 0, f"node --check app.js failed: {res.stderr}"
        real_pac_js = load_real_pac_js("127.0.0.1:1080")
        pac_script = (
            "function isPlainHostName(h){return !h.includes('.');}\n"
            "function shExpMatch(s,p){return new RegExp('^'+p.replace(/[.+^${}()|[\\]\\\\]/g,'\\\\$&').replace(/\\*/g,'.*').replace(/\\?/g,'.')+'$').test(s);}\n"
            "function _ip4(ip){const m=/^(\\d+)\\.(\\d+)\\.(\\d+)\\.(\\d+)$/.exec(ip);if(!m)return null;const o=m.slice(1).map(Number);if(o.some(n=>n<0||n>255))return null;return ((o[0]<<24)|(o[1]<<16)|(o[2]<<8)|o[3])>>>0;}\n"
            "function isInNet(h,pattern,mask){const a=_ip4(h),p=_ip4(pattern),k=_ip4(mask);return a!==null&&p!==null&&k!==null&&(a&k)===(p&k);}\n"
            f"{real_pac_js}\n"
            "const proxy='SOCKS5 127.0.0.1:1080; SOCKS 127.0.0.1:1080';\n"
            "const cases=[\n"
            "  ['http://node.ipv7/','node.ipv7',proxy],\n"
            "  ['http://ipv7/','ipv7',proxy],\n"
            "  ['http://localhost/','localhost',proxy],\n"
            "  ['http://127.0.0.1/','127.0.0.1',proxy],\n"
            "  ['http://intranet/','intranet',proxy],\n"
            "  ['http://169.254.169.254/','169.254.169.254',proxy],\n"
            "  ['http://metadata.google.internal./','metadata.google.internal.',proxy],\n"
            "  ['http://sub.metadata.google.internal/','sub.metadata.google.internal',proxy],\n"
            "  ['http://0x7f000001/','0x7f000001',proxy],\n"
            "  ['http://2130706433/','2130706433',proxy],\n"
            "  ['http://192.168.1.10/','192.168.1.10','DIRECT'],\n"
            "  ['http://10.0.0.5/','10.0.0.5','DIRECT'],\n"
            "  ['http://172.16.0.10/','172.16.0.10','DIRECT'],\n"
            "  ['https://example.com/','example.com',proxy+'; DIRECT'],\n"
            "];\n"
            "for(const [u,h,want] of cases){const got=FindProxyForURL(u,h);if(got!==want){console.error(h,'got',got,'want',want);process.exit(1);}}\n"
        )
        pac_res = subprocess.run(["node", "-e", pac_script], capture_output=True, text=True)
        assert pac_res.returncode == 0, f"PAC JS check failed: {pac_res.stderr}"
        ai_ui_script = (
            "const fs=require('fs'),vm=require('vm');\n"
            "const noop=()=>{}; const els={}; const stubEl=(id)=>{const e={style:{},attrs:{},addEventListener:noop,setAttribute(k,v){this.attrs[k]=v;},removeAttribute(k){delete this.attrs[k];},getContext:()=>({fillRect:noop,fillText:noop}),textContent:'',innerHTML:'',value:''};els[id]=e;return e;};\n"
            "const ctx={console,Date,Math,JSON,Array,String,Object,RegExp,Promise,fetch:async(path)=>({ok:true,json:async()=>path==='/api/ai/config'?{configured:false,commands:['probe.run']}:{}}),\n"
            "  localStorage:{getItem:()=> 'off',setItem:noop},\n"
            "  document:{hidden:false,getElementById:(id)=>els[id]||stubEl(id)},\n"
            "  window:{matchMedia:()=>({matches:true}),addEventListener:noop,requestAnimationFrame:noop,innerWidth:800,innerHeight:600}};\n"
            "ctx.globalThis=ctx;\n"
            f"vm.runInNewContext(fs.readFileSync({json.dumps(str(app_js))},'utf8'),ctx);\n"
            "(async()=>{\n"
            "  await new Promise(r=>setTimeout(r,20));\n"
            "  const ai=ctx.__netpulseAI;\n"
            "  if(!ai||typeof ai.renderMarkdownSafe!=='function')process.exit(2);\n"
            "  const sample='## 📡 Estado\\n### ⚡ Red\\n- 🟢 **Ping:** `12 ms`\\n1. Paso\\n\\n| M | V |\\n| :--- | :--- |\\n| MTU | 1500 |\\n\\n> ⚠️ <script>alert(1)</script> *atento*';\n"
            "  const html=ai.renderMarkdownSafe(sample);\n"
            "  if(!html.includes('<h3>📡 Estado</h3>')||!html.includes('<h4>⚡ Red</h4>')||!html.includes('<strong>Ping:</strong>')||!html.includes('<code>12 ms</code>')||!html.includes('<table>')||!html.includes('ai-quote-warn')||!html.includes('&lt;script&gt;')||html.includes('<script>'))process.exit(3);\n"
            "  const chips=ai.buildAIExecChips([{cmd:'probe.run',ok:true}],[]);if(!chips.includes('probe.run'))process.exit(4);\n"
            "  const cfgBox=ctx.document.getElementById('aiConfigBox');\n"
            "  if(!cfgBox||cfgBox.style.display==='block')process.exit(5);\n"
            "  ai.renderAIResponse({ok:false,error:'deepseek_api_key_not_configured'});\n"
            "  const reply1=(els['aiReplyBox']&&els['aiReplyBox'].innerHTML)||'';\n"
            "  if(!reply1.includes('Falta configurar la API Key')||reply1.includes('No se pudo completar'))process.exit(6);\n"
            "  if(cfgBox.style.display!=='block'||els['btnAiToggleCfg'].attrs['aria-expanded']!=='true')process.exit(7);\n"
            "  ai.renderAIResponse({ok:false,error:'network_down'});\n"
            "  const reply2=(els['aiReplyBox']&&els['aiReplyBox'].innerHTML)||'';\n"
            "  if(!reply2.includes('No se pudo completar la consulta'))process.exit(8);\n"
            "  await ai.sendAIPrompt();\n"
            "  const reply3=(els['aiReplyBox']&&els['aiReplyBox'].innerHTML)||'';\n"
            "  if(!reply3.includes('Escribe una consulta')||!reply3.includes('acceso rápido'))process.exit(9);\n"
            "})();\n"
        )
        ai_res = subprocess.run(["node", "-e", ai_ui_script], capture_output=True, text=True, encoding="utf-8")
        assert ai_res.returncode == 0, f"AI Markdown UI check failed ({ai_res.returncode}): {ai_res.stderr}"
        print("[OK] web app.js syntax + DOM IDs + AI Markdown/XSS + PAC JS simulation")


def check_assets_provenance() -> None:
    manifest = ROOT / "scripts" / "assets_sha256.json"
    assert manifest.exists(), "Missing scripts/assets_sha256.json provenance manifest"
    data = json.loads(manifest.read_text(encoding="utf-8")).get("assets", {})
    assert data, "Empty assets map in scripts/assets_sha256.json"
    for rel, expected in data.items():
        fp = ROOT / rel
        if rel.startswith("dist/") and not fp.exists():
            continue
        assert fp.exists(), f"Missing tracked asset: {rel}"
        got = hashlib.sha256(fp.read_bytes()).hexdigest()
        assert got == expected, f"ASSETS SHA-256 mismatch for {rel}: got {got}, want {expected}"
    print(f"[OK] ASSETS SHA-256 provenance verified ({len(data)} entries)")


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify NetPulse Go runtime invariants.")
    parser.add_argument("--metrics-only", action="store_true", help="Print Go modularity metrics JSON only.")
    args = parser.parse_args()

    metrics = measure_go_metrics()
    if args.metrics_only:
        print(json.dumps(metrics, indent=2))
        return 0

    check_go_toolchain()
    check_web_and_pac_js()
    check_assets_provenance()
    assert metrics["over120Count"] == 0, f"Functions > 120 lines detected: {metrics['functionsOver120Lines']}"
    print(
        f"[OK] Go modularity passed ({metrics['moduleCount']} modules, {metrics['totalLines']}L, "
        f"0 fns >120L, max={metrics['maxFunctionLines']}L)"
    )
    print("ALL NETPULSE GO INVARIANT CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
