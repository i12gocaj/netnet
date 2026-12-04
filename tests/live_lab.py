"""Prueba física acotada de un objetivo autorizado; informe y limpieza obligatoria.

sudo .venv/bin/python tests/live_lab.py --target 192.168.0.12
Verifica ARP emitido, PF/dummynet y reversión. La experiencia de Internet del
objetivo requiere un observador en ese dispositivo y no se presume verificada.
"""
from __future__ import annotations
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import socket
import sys
import time
import threading

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from backend import control, lab, meter, netinfo, scanner, wake
from backend.state import Device


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--target', required=True)
    parser.add_argument('--output', default=str(ROOT / 'output/lab/physical.json'))
    args = parser.parse_args()
    report = {'target': args.target, 'started': time.time(), 'checks': [], 'profiles': [],
              'internet_effect_observed_on_target': False,
              'physical_wake': 'No probado: el usuario indica que Wake-on-LAN está desactivado'}
    ctl = capture = usage = None
    originals = before_rules = None

    def check(name, passed, **evidence):
        report['checks'].append({'name': name, 'passed': bool(passed), **evidence})
        print(f"{'OK' if passed else 'FALLO'} · {name}", flush=True)
        if not passed:
            raise RuntimeError(name)

    def run(command):
        result = control._run(command)
        if result.returncode:
            raise RuntimeError(f'{command[0]}: {result.stderr.strip()}')
        return result.stdout

    def interrupted(*_):
        raise KeyboardInterrupt('Prueba interrumpida; restaurando')

    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    try:
        check('privilegios', os.geteuid() == 0)
        check('ningún control anterior pendiente', not Path(control.STATE_FILE).exists())
        env = netinfo.detect()
        check('objetivo en la subred, distinto del Mac y del gateway', env is not None
              and ipaddress.ip_address(args.target) in ipaddress.ip_network(env.cidr, strict=False)
              and args.target not in (env.ip, env.gateway_ip))
        reserved = {int(n) for n in re.findall(r'(?m)^0*(\d+):', run([control.DNCTL, 'list']))}
        check('rango dummynet libre', not any(control.PIPE_FIRST <= n <= control.PIPE_LAST for n in reserved))
        before_rules = run([control.PFCTL, '-sr']) + run([control.PFCTL, '-sn']) + run([control.PFCTL, '-s', 'dummynet'])
        check('anchor dummynet conectado al sistema', 'dummynet-anchor "com.apple/*"' in before_rules)
        originals = {key: run([control.SYSCTL, '-n', key]).strip()
                     for key in ('net.inet.ip.forwarding', 'net.inet.ip.redirect')}
        ctl = control.Controller(env)
        gateway_mac = ctl.ensure_gw_mac()
        target_mac = ctl.resolve_mac(args.target)
        check('identidad de enlace confirmada por ARP o ICMP/Ethernet', bool(gateway_mac and target_mac)
              and scanner.valid_mac(target_mac), target_mac=target_mac, gateway_mac=gateway_mac)
        device = Device(target_mac, args.target)
        from scapy.all import AsyncSniffer, ARP
        packets = []
        ready = threading.Event()
        def observe(packet):
            if ARP in packet and packet[ARP].op == 2:
                p = packet[ARP]
                if p.psrc in (args.target, env.gateway_ip) and p.pdst in (args.target, env.gateway_ip):
                    if len(packets) < 256:
                        packets.append({'source_ip': p.psrc, 'source_mac': p.hwsrc,
                                        'destination_ip': p.pdst, 'time': time.monotonic()})
        capture = AsyncSniffer(iface=env.iface, filter='arp', prn=observe, store=False, started_callback=ready.set)
        capture.start()
        check('captura ARP preparada', ready.wait(3))
        usage = meter.Meter(env.iface, env.mac)
        result = ctl.watch(device.ip, device.mac)
        check('medición sin límite', result.get('ok'), result=result)
        check('captura de metadatos preparada', usage.add(device.ip))
        time.sleep(3)
        report['observed_flows'] = usage.snapshot_flows(device.ip)
        ctl.restore(device.mac)
        usage.clear()
        for key in ('pause', 'modem', 'lag', 'loss'):
            began = time.monotonic()
            result = lab.apply_profile(ctl, device, key, 5)
            check(f'aplicar perfil {key}', result.get('ok'), result=result)
            victim = ctl.status()['victims'][device.mac]
            config = ''
            if victim['mode'] == 'limit':
                pipe = ctl._pipe_for[device.mac]
                config = run([control.DNCTL, 'pipe', str(pipe), 'show'])
                check(f'pipe del perfil {key} activo', str(pipe) in config, output=config[:1500])
            while device.mac in ctl.status()['victims'] and time.monotonic() - began < 10:
                ctl.expire_targets()
                time.sleep(.1)
            check(f'caducidad y liberación de {key}', device.mac not in ctl.status()['victims'])
            report['profiles'].append({'id': key, 'seconds_requested': 5,
                                       'seconds_observed': round(time.monotonic() - began, 2),
                                       'configuration': config[:1500]})
        check('ARP de corte observado en la interfaz', any(p['source_mac'] == control.FAKE_MAC for p in packets))
        check('ARP de restauración observado en la interfaz', any(p['source_ip'] == env.gateway_ip
              and p['source_mac'] == gateway_mac and p['destination_ip'] == args.target for p in packets))
        report['arp_frames_observed'] = len(packets)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
            receiver.bind(('127.0.0.1', 0)); receiver.settimeout(2)
            wake.send(device.mac, '127.0.0.1', '127.0.0.1', receiver.getsockname()[1])
            packet = receiver.recv(1024)
        check('paquete Wake-on-LAN recibido por UDP local', packet == wake.magic_packet(device.mac), bytes=len(packet))
    except BaseException as exc:
        report['error'] = str(exc)
    finally:
        if usage:
            usage.clear()
        if ctl:
            try:
                ctl.stop()
            except BaseException as exc:
                report['cleanup_error'] = str(exc)
        if capture:
            try:
                capture.stop()
            except Exception:
                pass
        if originals:
            after = {key: control._run([control.SYSCTL, '-n', key]).stdout.strip() for key in originals}
            report['checks'].append({'name': 'sysctl originales restaurados', 'passed': after == originals,
                                       'before': originals, 'after': after})
        if before_rules is not None:
            after_rules = (control._run([control.PFCTL, '-sr']).stdout + control._run([control.PFCTL, '-sn']).stdout
                           + control._run([control.PFCTL, '-s', 'dummynet']).stdout)
            report['checks'].append({'name': 'ruleset principal conservado', 'passed': after_rules == before_rules,
                                       'sha256_before': hashlib.sha256(before_rules.encode()).hexdigest(),
                                       'sha256_after': hashlib.sha256(after_rules.encode()).hexdigest()})
        if ctl:
            pipes = control._run([control.DNCTL, 'list']).stdout
            ids = {int(n) for n in re.findall(r'(?m)^0*(\d+):', pipes)}
            report['checks'].append({'name': 'sin pipes ni objetivos residuales', 'passed': not ctl.victims
                and not any(control.PIPE_FIRST <= n <= control.PIPE_LAST for n in ids)
                and not Path(control.STATE_FILE).exists()})
        report['finished'] = time.time()
        report['passed'] = not report.get('error') and not report.get('cleanup_error') and all(c['passed'] for c in report['checks'])
        output = Path(args.output); output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(report, indent=2, ensure_ascii=False)); output.chmod(0o600)
        if os.geteuid() == 0:
            owner = ROOT.stat()
            os.chown(output, owner.st_uid, owner.st_gid)
        print(f"Informe: {output}\nResultado: {'OK' if report['passed'] else 'REVISAR'}", flush=True)
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
