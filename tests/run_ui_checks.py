"""Regresiones de Netnet con SQLite temporal y navegador aislado, sin sudo."""
from __future__ import annotations
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
import urllib.request

ROOT=Path(__file__).resolve().parent.parent
OUT=ROOT/'output/ui-performance'


def run():
    OUT.mkdir(parents=True,exist_ok=True)
    for command in ([sys.executable,'-m','unittest','discover','-s','tests','-q'],
                    ['node','tests/test_charts.js'],['node','tests/test_ui_core.js'],
                    ['node','--check','frontend/js/app.js']):
        subprocess.run(command,cwd=ROOT,check=True)
    with socket.socket() as sock:
        if sock.connect_ex(('127.0.0.1',8878))==0:
            raise RuntimeError('El puerto 8878 está ocupado. Cierra su preview de pruebas antes de repetir; no se detienen procesos ajenos.')
    override=os.environ.get('NETNET_PLAYWRIGHT_CLI')
    wrapper=Path.home()/'.codex/skills/playwright/scripts/playwright_cli.sh'
    cli=[override] if override else [str(wrapper)] if wrapper.is_file() else ['npx','--yes','--package','@playwright/cli','playwright-cli']
    session=f'netnet-ui-check-{os.getpid()}'
    cli += ['--session',session]
    env=dict(os.environ,NETNET_PREVIEW_CONTROL='1',NETNET_PREVIEW_UNNAMED='1',
             NETNET_PREVIEW_DOMAINS='500',NETNET_PREVIEW_DEVICES='200',
             PYTHONPATH=str(ROOT),PYTHONDONTWRITEBYTECODE='1')
    preview=None;opened=False
    with (OUT/'preview.log').open('w') as preview_log,(OUT/'browser-run.log').open('w') as browser_log:
        try:
            preview=subprocess.Popen([sys.executable,'tests/preview_server.py'],cwd=ROOT,env=env,
                                     stdout=preview_log,stderr=subprocess.STDOUT)
            deadline=time.monotonic()+10
            while time.monotonic()<deadline:
                if preview.poll() is not None:raise RuntimeError('El preview no arrancó; consulta output/ui-performance/preview.log')
                try:
                    with urllib.request.urlopen('http://127.0.0.1:8878/health',timeout=.3) as response:
                        if response.status==200:break
                except OSError:time.sleep(.1)
            else:raise RuntimeError('Timeout esperando al preview')
            opened=True
            subprocess.run([*cli,'open','http://127.0.0.1:8878'],cwd=ROOT,stdout=browser_log,
                           stderr=subprocess.STDOUT,timeout=60,check=True)
            subprocess.run([*cli,'run-code','--filename','tests/ui_regression.browser.js'],cwd=ROOT,
                           stdout=browser_log,stderr=subprocess.STDOUT,timeout=90,check=True)
            browser_log.flush()
            log=(OUT/'browser-run.log').read_text()
            marker='### Result\n'
            if marker not in log:raise RuntimeError('El navegador no devolvió el resultado de regresión')
            report=json.loads(log.split(marker,1)[1].split('\n### Ran',1)[0])
            if not report.get('passed'):raise RuntimeError('Regresión de interfaz fallida')
            (OUT/'browser-result.json').write_text(json.dumps(report,ensure_ascii=False,indent=2))
            print(json.dumps(report,ensure_ascii=False),flush=True)
        finally:
            if opened:
                try:subprocess.run([*cli,'close'],cwd=ROOT,stdout=browser_log,stderr=subprocess.STDOUT,timeout=15)
                except subprocess.TimeoutExpired:pass
            if preview:
                preview.terminate()
                try:preview.wait(timeout=5)
                except subprocess.TimeoutExpired:preview.kill();preview.wait(timeout=3)


if __name__=='__main__':
    try:run()
    except Exception as exc:
        print(f'ERROR: {exc}',file=sys.stderr);sys.exit(1)
