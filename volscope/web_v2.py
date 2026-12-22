from __future__ import annotations
from volscope.version import __version__
import asyncio
import json
import logging
import os
import shutil
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from fastapi import BackgroundTasks, Body, FastAPI, File, Form, HTTPException, Request, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
logger = logging.getLogger('volscope.web')
app = FastAPI(title='VolScope - DFIR/SOC Memory Forensics', description='Web UI + REST API + WebSocket real-time updates', version=__version__)

class JobState:

    def __init__(self):
        self.case_name: str = ''
        self.dump_path: str = ''
        self.status: str = 'idle'
        self.started_at: float = 0
        self.ended_at: float = 0
        self.plugins_total: int = 0
        self.plugins_completed: int = 0
        self.plugins_failed: int = 0
        self.plugin_progress: list[dict] = []
        self.summary: dict = {}
        self.case_dir: str = ''
job_state = JobState()
connected_websockets: list[WebSocket] = []

async def broadcast_update(message: dict):
    for ws in connected_websockets[:]:
        try:
            await ws.send_json(message)
        except Exception:
            try:
                connected_websockets.remove(ws)
            except ValueError:
                pass

def broadcast_update_sync(message: dict):
    for ws in connected_websockets[:]:
        try:
            loop = asyncio.new_event_loop()
            try:
                loop.run_until_complete(ws.send_json(message))
            finally:
                loop.close()
        except Exception:
            pass

def run_pipeline_background(dump_path: str, case_name: str):
    from volscope import VolScope
    from volscope.pipeline import PipelineConfig
    job_state.status = 'running'
    job_state.started_at = time.time()
    job_state.case_name = case_name
    job_state.dump_path = dump_path
    job_state.plugin_progress = []

    def progress_callback(msg: str):
        if '[' in msg and ']' in msg and ('/' in msg):
            try:
                progress_part = msg[msg.find('['):msg.find(']') + 1]
                nums = progress_part.strip('[]').split('/')
                completed = int(nums[0])
                total = int(nums[1])
                job_state.plugins_completed = completed
                job_state.plugins_total = total
                rest = msg[msg.find(']') + 2:].strip()
                plugin_name = rest.split('(')[0].strip()
                status = '+' if '+' in rest else 'x' if 'x' in rest else '?'
                job_state.plugin_progress.append({'plugin': plugin_name, 'status': status, 'raw': msg, 'timestamp': time.time()})
                broadcast_update_sync({'type': 'plugin_progress', 'data': {'completed': completed, 'total': total, 'plugin': plugin_name, 'status': status}})
            except Exception:
                pass
    cfg = PipelineConfig(case_name=case_name, output_dir='/tmp/volscope', generate_html=True, generate_pdf=False, build_timeline=True)
    cfg.progress_callback = progress_callback
    try:
        vs = VolScope()
        summary = vs.run_pipeline(dump_path, case_name=case_name, config=cfg)
        job_state.summary = summary
        job_state.case_dir = summary.get('case_dir', '')
        job_state.status = 'completed'
        job_state.ended_at = time.time()
        broadcast_update_sync({'type': 'job_completed', 'data': {'status': 'completed', 'duration': job_state.ended_at - job_state.started_at, 'plugins_run': len(summary.get('plugins_run', [])), 'plugins_failed': len(summary.get('plugins_failed', [])), 'case_dir': job_state.case_dir}})
    except Exception as e:
        logger.exception(f'Pipeline failed: {e}')
        job_state.status = 'failed'
        job_state.ended_at = time.time()
        broadcast_update_sync({'type': 'job_failed', 'data': {'error': str(e)}})

@app.get('/health')
async def health():
    return {'status': 'ok', 'tool': 'volscope', 'version': __version__, 'plugins_total': len(_get_plugins())}

@app.get('/api/v1/plugins')
async def list_plugins(category: str | None=None, os_filter: str | None=None):
    from volscope import VolScope
    vs = VolScope()
    plugins = vs.list_plugins(os_filter=os_filter)
    if category:
        result = {}
        for name, desc in plugins.items():
            try:
                cls = vs.registry.get_plugin(name)
                if cls.metadata.category == category:
                    result[name] = desc
            except KeyError:
                pass
        return result
    return plugins

@app.get('/api/v1/categories')
async def list_categories():
    from volscope.plugins import PluginRegistry
    registry = PluginRegistry()
    return registry.list_categories()

@app.post('/api/v1/scan')
async def start_scan(background_tasks: BackgroundTasks, dump_path: str=Form(...), case_name: str=Form('web-case')):
    if not Path(dump_path).exists():
        raise HTTPException(status_code=404, detail=f'Dump not found: {dump_path}')
    if job_state.status == 'running':
        raise HTTPException(status_code=409, detail='Another scan is running')
    background_tasks.add_task(run_pipeline_background, dump_path, case_name)
    return {'status': 'started', 'case_name': case_name, 'dump_path': dump_path}

@app.get('/api/v1/status')
async def get_status():
    return {'status': job_state.status, 'case_name': job_state.case_name, 'dump_path': job_state.dump_path, 'plugins_total': job_state.plugins_total, 'plugins_completed': job_state.plugins_completed, 'plugins_failed': job_state.plugins_failed, 'duration_sec': job_state.ended_at - job_state.started_at if job_state.ended_at else time.time() - job_state.started_at if job_state.status == 'running' else 0, 'case_dir': job_state.case_dir, 'summary': job_state.summary}

@app.get('/api/v1/results')
async def get_results():
    if not job_state.case_dir or not Path(job_state.case_dir).exists():
        raise HTTPException(status_code=404, detail='No results available')
    case_path = Path(job_state.case_dir)
    results = {}
    for fname in ['os_info.json', 'anomalies.json', 'summary.json']:
        p = case_path / fname
        if p.exists():
            results[fname.replace('.json', '')] = json.loads(p.read_text())
    plugins_dir = case_path / 'plugins'
    if plugins_dir.exists():
        results['plugins'] = {}
        for p in plugins_dir.glob('*.json'):
            results['plugins'][p.stem] = json.loads(p.read_text())
    for fmt in ['results.sarif', 'results.stix.json', 'results.misp.json']:
        p = case_path / fmt
        if p.exists():
            results[fmt.replace('.json', '').replace('results.', '')] = p.stat().st_size
    return results

@app.get('/api/v1/download/{filename}')
async def download_file(filename: str):
    if not job_state.case_dir:
        raise HTTPException(status_code=404, detail='No case available')
    target = Path(job_state.case_dir) / filename
    if not target.exists() or not target.is_file():
        raise HTTPException(status_code=404, detail=f'File not found: {filename}')
    return FileResponse(str(target), filename=filename)

@app.get('/api/v1/performance')
async def get_performance():
    if not job_state.summary:
        return {'message': 'No scan completed yet'}
    plugins = job_state.summary.get('plugins_run', [])
    by_category = {}
    total_time = 0
    for p in plugins:
        cat = p.get('category', 'general')
        if cat not in by_category:
            by_category[cat] = {'count': 0, 'duration_sec': 0, 'rows': 0}
        by_category[cat]['count'] += 1
        by_category[cat]['duration_sec'] += p.get('duration_sec', 0)
        by_category[cat]['rows'] += p.get('rows', 0)
        total_time += p.get('duration_sec', 0)
    return {'total_duration_sec': job_state.ended_at - job_state.started_at if job_state.ended_at else 0, 'plugins_total': len(plugins), 'by_category': by_category, 'wall_clock_total': total_time, 'speedup_estimate': total_time / (job_state.ended_at - job_state.started_at) if job_state.ended_at else 0}

@app.websocket('/ws')
async def websocket_endpoint(ws: WebSocket):
    await ws.accept()
    connected_websockets.append(ws)
    try:
        await ws.send_json({'type': 'init', 'data': {'status': job_state.status, 'case_name': job_state.case_name, 'plugins_total': job_state.plugins_total, 'plugins_completed': job_state.plugins_completed}})
        while True:
            try:
                await asyncio.wait_for(ws.receive_text(), timeout=30.0)
            except asyncio.TimeoutError:
                await ws.send_json({'type': 'ping'})
    except WebSocketDisconnect:
        pass
    finally:
        if ws in connected_websockets:
            connected_websockets.remove(ws)

@app.get('/', response_class=HTMLResponse)
async def dashboard():
    return HTMLResponse(_dashboard_html())

@app.get('/scan', response_class=HTMLResponse)
async def scan_page():
    return HTMLResponse(_scan_html())

@app.get('/results', response_class=HTMLResponse)
async def results_page():
    return HTMLResponse(_results_html())

def _get_plugins() -> dict:
    try:
        from volscope import VolScope
        return VolScope().list_plugins()
    except Exception:
        return {}

def _dashboard_html() -> str:
    plugins = _get_plugins()
    return f"""<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="UTF-8">\n<title>VolScope Dashboard</title>\n<style>\nbody {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background: #0f1419; color: #e6e6e6; margin: 0; padding: 32px; }}\nh1, h2, h3 {{ color: #ff6b35; }}\n.section {{ background: #1a1f26; padding: 24px; border-radius: 12px; margin-bottom: 24px; border: 1px solid #2d3239; }}\n.stat-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 16px; }}\n.stat-card {{ background: #181c22; padding: 16px; border-radius: 8px; border-left: 3px solid #4ec9b0; }}\n.stat-card .num {{ font-size: 32px; font-weight: 700; color: #4ec9b0; }}\n.stat-card .label {{ font-size: 12px; color: #888; text-transform: uppercase; }}\n.btn {{ display: inline-block; padding: 8px 16px; background: #ff6b35; color: white; border-radius: 6px; text-decoration: none; margin: 8px 0; }}\n.progress {{ background: #2d3239; height: 20px; border-radius: 10px; overflow: hidden; }}\n.progress-bar {{ height: 100%; background: linear-gradient(90deg, #4ec9b0, #ff6b35); transition: width 0.3s; }}\n.plugin-list {{ max-height: 400px; overflow-y: auto; }}\n.plugin-item {{ padding: 8px; border-bottom: 1px solid #2d3239; }}\n.plugin-item.success {{ color: #6a9955; }}\n.plugin-item.fail {{ color: #f44747; }}\n</style>\n</head>\n<body>\n<h1>VolScope Dashboard</h1>\n<p>DFIR/SOC Memory Forensics</p>\n\n<div class="section">\n  <h2>Overview</h2>\n  <div class="stat-grid">\n    <div class="stat-card"><div class="num">{len(plugins)}</div><div class="label">Plugins</div></div>\n    <div class="stat-card"><div class="num">5</div><div class="label">Dump formats</div></div>\n    <div class="stat-card"><div class="num">3</div><div class="label">Output formats</div></div>\n    <div class="stat-card"><div class="num">4</div><div class="label">Parallel workers</div></div>\n    <div class="stat-card"><div class="num">LRU</div><div class="label">Read cache</div></div>\n  </div>\n</div>\n\n<div class="section">\n  <h2>Job Status</h2>\n  <div id="status">Status: <span id="status-text">idle</span></div>\n  <div id="progress-container" style="display:none;">\n    <div class="progress"><div id="progress-bar" class="progress-bar" style="width: 0%"></div></div>\n    <div id="progress-text">0 / 0 plugins</div>\n  </div>\n  <a href="/scan" class="btn">+ New scan</a>\n  <a href="/results" class="btn">View results</a>\n</div>\n\n<div class="section">\n  <h2>Plugins ({len(plugins)})</h2>\n  <div class="plugin-list">\n"""
    items = ''.join((f'<div class="plugin-item">{n}: {plugins[n][:80]}</div>' for n in sorted(plugins.keys())))
    return f"""<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="UTF-8">\n<title>VolScope Dashboard</title>\n<style>\nbody {{ font-family: -apple-system, sans-serif; background: #0f1419; color: #e6e6e6; margin: 0; padding: 32px; }}\nh1, h2 {{ color: #ff6b35; }}\n.section {{ background: #1a1f26; padding: 24px; border-radius: 12px; margin-bottom: 24px; border: 1px solid #2d3239; }}\n.stat-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 16px; }}\n.stat-card {{ background: #181c22; padding: 16px; border-radius: 8px; border-left: 3px solid #4ec9b0; }}\n.stat-card .num {{ font-size: 32px; font-weight: 700; color: #4ec9b0; }}\n.stat-card .label {{ font-size: 12px; color: #888; text-transform: uppercase; }}\n.btn {{ display: inline-block; padding: 8px 16px; background: #ff6b35; color: white; border-radius: 6px; text-decoration: none; margin: 8px 0; }}\n.progress {{ background: #2d3239; height: 20px; border-radius: 10px; overflow: hidden; }}\n.progress-bar {{ height: 100%; background: linear-gradient(90deg, #4ec9b0, #ff6b35); transition: width 0.3s; }}\n.plugin-list {{ max-height: 400px; overflow-y: auto; }}\n.plugin-item {{ padding: 8px; border-bottom: 1px solid #2d3239; font-family: monospace; font-size: 12px; }}\n</style>\n</head>\n<body>\n<h1>VolScope Dashboard</h1>\n<p>DFIR/SOC Memory Forensics</p>\n\n<div class="section">\n  <h2>Overview</h2>\n  <div class="stat-grid">\n    <div class="stat-card"><div class="num">{len(plugins)}</div><div class="label">Plugins</div></div>\n    <div class="stat-card"><div class="num">5</div><div class="label">Dump formats</div></div>\n    <div class="stat-card"><div class="num">3</div><div class="label">Output formats</div></div>\n    <div class="stat-card"><div class="num">4</div><div class="label">Parallel workers</div></div>\n    <div class="stat-card"><div class="num">LRU</div><div class="label">Read cache</div></div>\n  </div>\n</div>\n\n<div class="section">\n  <h2>Job Status</h2>\n  <div>Status: <span id="status-text">idle</span></div>\n  <div id="progress-container" style="display:none; margin-top: 12px;">\n    <div class="progress"><div id="progress-bar" class="progress-bar" style="width: 0%"></div></div>\n    <div id="progress-text" style="margin-top: 4px; font-size: 12px; color: #888;">0 / 0 plugins</div>\n  </div>\n  <div style="margin-top: 16px;">\n    <a href="/scan" class="btn">+ New scan</a>\n    <a href="/results" class="btn">View results</a>\n    <a href="/docs" class="btn">API docs</a>\n  </div>\n</div>\n\n<div class="section">\n  <h2>Plugins ({len(plugins)})</h2>\n  <div class="plugin-list">\n    {items}\n  </div>\n</div>\n\n<script>\nconst ws = new WebSocket(`${{location.protocol === 'https:' ? 'wss' : 'ws'}}://${{location.host}}/ws`);\nws.onmessage = (event) => {{\n  const msg = JSON.parse(event.data);\n  if (msg.type === 'init' || msg.type === 'plugin_progress' || msg.type === 'job_completed' || msg.type === 'job_failed') {{\n    const data = msg.data;\n    if (data.status) document.getElementById('status-text').innerText = data.status;\n    if (data.plugins_total > 0) {{\n      document.getElementById('progress-container').style.display = 'block';\n      const pct = (data.plugins_completed / data.plugins_total) * 100;\n      document.getElementById('progress-bar').style.width = pct + '%';\n      document.getElementById('progress-text').innerText = `${{data.plugins_completed}} / ${{data.plugins_total}} plugins`;\n    }}\n  }}\n}};\n</script>\n</body>\n</html>"""

def _scan_html() -> str:
    return '<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="UTF-8">\n<title>VolScope - Scan</title>\n<style>\nbody { font-family: -apple-system, sans-serif; background: #0f1419; color: #e6e6e6; margin: 0; padding: 32px; }\nh1 { color: #ff6b35; }\n.form-group { margin-bottom: 16px; }\ninput, button { padding: 8px; border-radius: 4px; border: 1px solid #2d3239; background: #181c22; color: #e6e6e6; }\nbutton { background: #ff6b35; cursor: pointer; }\n</style>\n</head>\n<body>\n<h1>Start Scan</h1>\n<form id="scan-form">\n  <div class="form-group">\n    <label>Dump path:</label><br>\n    <input type="text" name="dump_path" required size="80" placeholder="/path/to/dump.dmp">\n  </div>\n  <div class="form-group">\n    <label>Case name:</label><br>\n    <input type="text" name="case_name" value="web-case">\n  </div>\n  <button type="submit">Start scan</button>\n</form>\n<div id="result"></div>\n<a href="/"><- Back</a>\n<script>\nconst form = document.getElementById(\'scan-form\');\nform.onsubmit = async (e) => {\n  e.preventDefault();\n  const formData = new FormData(form);\n  const resp = await fetch(\'/api/v1/scan\', { method: \'POST\', body: formData });\n  const data = await resp.json();\n  document.getElementById(\'result\').innerText = JSON.stringify(data, null, 2);\n  if (resp.ok) {\n    setTimeout(() => location.href = \'/\', 1000);\n  }\n};\n</script>\n</body>\n</html>'

def _results_html() -> str:
    return '<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="UTF-8">\n<title>VolScope - Results</title>\n<style>\nbody { font-family: -apple-system, sans-serif; background: #0f1419; color: #e6e6e6; margin: 0; padding: 32px; }\nh1, h2 { color: #ff6b35; }\n.section { background: #1a1f26; padding: 24px; border-radius: 12px; margin-bottom: 24px; }\n.plugin-result { padding: 8px; border-bottom: 1px solid #2d3239; cursor: pointer; }\n.plugin-result:hover { background: #2d3239; }\na { color: #4ec9b0; }\n</style>\n</head>\n<body>\n<h1>Scan Results</h1>\n<div id="results">\n  <p>Loading...</p>\n</div>\n<script>\nfetch(\'/api/v1/results\').then(r => r.json()).then(data => {\n  const results = document.getElementById(\'results\');\n  let html = \'\';\n  if (data.summary) {\n    html += \'<div class="section"><h2>Summary</h2>\';\n    html += `<pre>${JSON.stringify(data.summary, null, 2)}</pre></div>`;\n  }\n  if (data.plugins) {\n    html += \'<div class="section"><h2>Plugin Results</h2>\';\n    for (const [name, result] of Object.entries(data.plugins)) {\n      html += `<div class="plugin-result"><span>${name}</span> (${result.rows ? result.rows.length : 0} rows)</div>`;\n    }\n    html += \'</div>\';\n  }\n  if (data.sarif) html += \'<div><a href="/api/v1/download/results.sarif">Download SARIF</a></div>\';\n  if (data.stix) html += \'<div><a href="/api/v1/download/results.stix.json">Download STIX</a></div>\';\n  if (data.misp) html += \'<div><a href="/api/v1/download/results.misp.json">Download MISP</a></div>\';\n  results.innerHTML = html;\n}).catch(e => {\n  document.getElementById(\'results\').innerText = \'No results yet. Run a scan first.\';\n});\n</script>\n</body>\n</html>'
