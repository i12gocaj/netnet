"""Ensayo real acotado: mapa global, dominios, pausa/reanudación y programas.

La observación y los efectos se detienen al finalizar, incluso tras un error.
Los efectos de laboratorio solo se aplican al objetivo explícito --target.
"""
from __future__ import annotations
import argparse
import concurrent.futures
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import socket
import ssl
import sys
import tempfile
import threading
import time
import urllib.request
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from backend import control,db,lab,meter,netinfo,scanner
from backend.continuous import ContinuousMap
from backend.guard import GatewayGuard
from backend.neighbors import read_neighbors
from backend.state import State


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--target',required=True);parser.add_argument('--output',required=True)
    parser.add_argument('--probe-ip',help='IP verificada de example.com para probar SNI si el resolvedor del entorno rechaza DNS')
    args=parser.parse_args();report={'target':args.target,'started':time.time(),'checks':[],'programs':[]}
    ctl=usage=monitor=trace=manager=None;before=None;originals=None
    def check(name,condition,**evidence):
        report['checks'].append(dict(name=name,passed=bool(condition),**evidence));print(('OK' if condition else 'FALLO')+' · '+name,flush=True)
        if not condition:raise RuntimeError(name)
    def command(args):
        result=control._run(args)
        if result.returncode:raise RuntimeError(result.stderr.strip())
        return result.stdout
    def rules():return ''.join(command([control.PFCTL,'-s',kind]) for kind in ('rules','nat','dummynet'))
    def interrupted(*args):raise KeyboardInterrupt('Ensayo interrumpido; restaurando')
    signal.signal(signal.SIGINT,interrupted);signal.signal(signal.SIGTERM,interrupted)
    temp=tempfile.TemporaryDirectory(prefix='netnet-live-data-')
    try:
        check('privilegios y ausencia de otro control',os.geteuid()==0 and not Path(control.STATE_FILE).exists())
        env=netinfo.detect();check('objetivo en la LAN y distinto del Mac/gateway',env and ipaddress.ip_address(args.target) in ipaddress.ip_network(env.cidr) and args.target not in (env.ip,env.gateway_ip))
        reserved={int(n) for n in re.findall(r'(?m)^0*(\d+):',command([control.DNCTL,'list']))}
        check('rango de pipes libre',not any(control.PIPE_FIRST<=n<=control.PIPE_LAST for n in reserved))
        before=rules();originals={key:command([control.SYSCTL,'-n',key]).strip() for key in ('net.inet.ip.forwarding','net.inet.ip.redirect')}
        db._DB_PATH=str(Path(temp.name)/'inventory.db');db.init();state=State();state.set_env(env)
        seen=scanner.scan(env.cidr,env.iface,env.ip,active=True)
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            replies=list(pool.map(scanner._ping,[s.ip for s in seen]))
        for s,alive in zip(seen,replies):s.confirmed=s.confirmed or alive
        seen=[s for s in seen if s.mac!=env.mac]+[scanner.Seen(env.ip,env.mac,source='Interfaz local')]
        state.update_from_scan(seen);v6=read_neighbors(socket.AF_INET6) or [];state.apply_ipv6(v6)
        state.get(env.mac).ipv6=env.ipv6
        ctl=control.Controller(env);check('gateway resuelto',bool(ctl.ensure_gw_mac()))
        target_mac=ctl.resolve_mac(args.target);check('objetivo confirmado en enlace',bool(target_mac) and target_mac not in (env.mac,ctl.gw_mac))
        state.update_from_scan([scanner.Seen(args.target,target_mac,confirmed=True)])
        target=state.get(target_mac);target.online=True
        from scapy.all import AsyncSniffer,ARP
        counts={'poison':0,'heal':0};ready=threading.Event()
        def observe(packet):
            if ARP not in packet or packet[ARP].op!=2:return
            p=packet[ARP]
            if p.psrc==env.gateway_ip and p.hwsrc==env.mac:counts['poison']+=1
            if p.psrc==env.gateway_ip and p.hwsrc==ctl.gw_mac:counts['heal']+=1
        trace=AsyncSniffer(iface=env.iface,filter='arp',store=False,prn=observe,started_callback=ready.set);trace.start();check('captura ARP preparada',ready.wait(3))
        usage=meter.Meter(env.iface,env.mac);guard=GatewayGuard();monitor=ContinuousMap(state,ctl,usage,guard)
        monitor.start()
        until=time.monotonic()+8
        while time.monotonic()<until:
            monitor.reconcile();time.sleep(.3)
        status=monitor.snapshot();check('todos los equipos IPv4 disponibles incorporados',status['eligible']>0 and status['watching']==status['eligible'],status=status)
        check('observación sin TTL',all(v.get('deadline') is None for v in ctl.victims.values()))
        check('gateway y Mac sin interceptar',env.mac not in ctl.victims and all(v['ip']!=env.gateway_ip for v in ctl.victims.values()))
        try:
            if args.probe_ip:
                address=str(ipaddress.ip_address(args.probe_ip))
                with socket.create_connection((address,443),timeout=5) as tcp:
                    with ssl.create_default_context().wrap_socket(tcp,server_hostname='example.com') as tls:
                        tls.sendall(b'GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n');tls.recv(2048)
                report['probe_ip']=address
            else:
                opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
                with opener.open('https://example.com/',timeout=5) as response:response.read(2048)
            report['generated_https_probe']='completed'
        except Exception as exc:report['generated_https_probe']=str(exc)
        time.sleep(1)
        filtered=usage.map_snapshot(domain='example.com',limit=50)
        check('dominio real observado y filtrado',bool(filtered['flows']),sources=sorted({r['domain_source'] for r in filtered['flows']}))
        report['generated_domain_flow_count']=filtered['total'];report['all_observed_flow_count']=usage.map_snapshot(limit=1)['total']
        report['ipv6_neighbor_count']=len(v6)
        check('captura NDP IPv6 disponible',isinstance(v6,list),neighbors=len(v6))
        monitor.pause();check('pausa libera su ARP y referencias de captura',not ctl.victims and not usage.active)
        monitor.start();until=time.monotonic()+8
        while time.monotonic()<until:monitor.reconcile();time.sleep(.3)
        check('reanudar vuelve a cubrir disponibles',monitor.snapshot()['watching']==monitor.snapshot()['eligible'])
        manager=lab.Experiments(ctl)
        custom=[{'profile':'normal','seconds':2},{'profile':'pause','seconds':2},{'profile':'lag','seconds':2}]
        for profile,duration,steps in (('chaos',7,custom),('wave',10,None),('bursts',10,None)):
            target.action='lab';target.managed=True;target.lab_profile=profile
            manager.start(target,profile,duration,steps);began=time.monotonic();observed={};configs=[]
            while time.monotonic()-began<duration+2:
                errors=manager.tick()
                if errors:raise RuntimeError(str(errors))
                ctl.expire_targets();info=manager.status(target.mac)
                if info and info['step'] not in observed:
                    observed[info['step']]=info['phase']
                    pipe=ctl._pipe_for.get(target.mac)
                    if pipe is not None:configs.append(command([control.DNCTL,'pipe',str(pipe),'show']))
                if not info:
                    target.action='none';target.managed=False;target.lab_profile=None
                    monitor.reconcile();break
                monitor.reconcile();time.sleep(.25)
            check('programa '+profile+' cambia de fase',len(observed)>=2,phases=observed)
            check('programa '+profile+' termina y vuelve al mapa',target.action=='observe' and ctl.victims.get(target.mac,{}).get('deadline') is None)
            report['programs'].append(dict(profile=profile,phases=observed,configurations=configs))
        monitor.pause();manager.cancel_all();ctl.panic()
        check('parada global sin reactivación',not ctl.victims and not monitor.enabled and not manager.jobs)
        check('ARP de observación y restauración emitido',counts['poison']>0 and counts['heal']>0,counts=counts)
        report['continuous_status_tested']=status
    except BaseException as exc:report['error']=str(exc)
    finally:
        for name,obj,method in (('experiments',manager,'cancel_all'),('monitor',monitor,'pause'),('meter',usage,'clear'),('controller',ctl,'stop'),('trace',trace,'stop')):
            if obj:
                try:getattr(obj,method)()
                except Exception as exc:report.setdefault('cleanup_errors',[]).append(name+': '+str(exc))
        if originals:
            after={key:control._run([control.SYSCTL,'-n',key]).stdout.strip() for key in originals}
            report['checks'].append(dict(name='sysctl originales conservados',passed=after==originals,before=originals,after=after))
        if before is not None:
            after=rules();report['checks'].append(dict(name='ruleset principal conservado',passed=after==before,sha256_before=hashlib.sha256(before.encode()).hexdigest(),sha256_after=hashlib.sha256(after.encode()).hexdigest()))
        if ctl:
            ids={int(n) for n in re.findall(r'(?m)^0*(\d+):',control._run([control.DNCTL,'list']).stdout)}
            report['checks'].append(dict(name='sin pipes ni marcador residuales',passed=not any(control.PIPE_FIRST<=n<=control.PIPE_LAST for n in ids) and not Path(control.STATE_FILE).exists()))
        report['finished']=time.time();report['passed']=not report.get('error') and not report.get('cleanup_errors') and all(c['passed'] for c in report['checks'])
        path=Path(args.output);path.parent.mkdir(parents=True,exist_ok=True);path.write_text(json.dumps(report,indent=2,ensure_ascii=False));path.chmod(0o600)
        if os.geteuid()==0:os.chown(path,ROOT.stat().st_uid,ROOT.stat().st_gid)
        temp.cleanup();print('Informe: '+str(path)+' · '+('OK' if report['passed'] else 'REVISAR'),flush=True)
    return 0 if report['passed'] else 1


if __name__=='__main__':raise SystemExit(main())
