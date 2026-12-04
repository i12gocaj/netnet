"""Perfiles acotados de emulación de red, aplicados a un único dispositivo."""
PROFILES = {
    "pause": {"name": "Pausa dramática", "description": "Sin Internet durante unos segundos", "kick": True},
    "modem": {"name": "Viaje a 1998", "description": "56 Kbps compartidos entre subida y bajada", "kbps": 56},
    "lag": {"name": "Lag de jefe final", "description": "250 ms añadidos por sentido (hasta 500 ms de RTT)", "kbps": 0, "delay_ms": 250},
    "loss": {"name": "Wi-Fi de cartón", "description": "2 % de pérdida aleatoria por paquete", "kbps": 0, "loss_pct": 2.0},
}


def apply_profile(controller, device, profile: str, seconds: int) -> dict:
    config = PROFILES[profile]
    if config.get("kick"):
        return controller.kick(device.ip, device.mac, expires_in=seconds)
    return controller.limit(device.ip, device.mac, config["kbps"],
                            delay_ms=config.get("delay_ms", 0), loss_pct=config.get("loss_pct", 0),
                            expires_in=seconds)

# Secuencias discretas y reproducibles, sin bucles de emisiones ni tráfico de carga.
PROFILES.update({
    'chaos': {'name':'Caos programado','description':'Normal → pausa → lag → módem, en bucle acotado','kbps':0,
              'steps':[{'profile':'normal','seconds':10},{'profile':'pause','seconds':3},
                       {'profile':'lag','seconds':8},{'profile':'modem','seconds':8}]},
    'wave': {'name':'Montaña rusa de lag','description':'El retardo sube y baja entre 0 y 750 ms por sentido','kbps':0,
             'steps':[{'seconds':4,'delay_ms':n,'kbps':0} for n in (0,100,250,500,750,500,250,100)]},
    'bursts': {'name':'Pérdidas por ráfagas','description':'8 s estable y 2 s al 20 % de pérdida','kbps':0,
               'steps':[{'seconds':8,'kbps':0,'loss_pct':0},{'seconds':2,'kbps':0,'loss_pct':20}]},
})


def validate_steps(steps):
    if not isinstance(steps,list) or not 1 <= len(steps) <= 16:
        raise ValueError('La secuencia admite entre 1 y 16 pasos')
    out=[]
    for step in steps:
        if not isinstance(step,dict) or set(step)-{'profile','seconds','kbps','delay_ms','loss_pct'}:
            raise ValueError('Paso de secuencia no válido')
        duration=step.get('seconds',5)
        if isinstance(duration,bool) or not isinstance(duration,int) or not 2 <= duration <= 60:
            raise ValueError('Cada paso debe durar entre 2 y 60 segundos')
        key=step.get('profile','normal')
        if key not in ('normal','pause','modem','lag','loss'):
            raise ValueError('Los pasos solo pueden usar perfiles simples')
        config=dict(PROFILES.get(key,{'kbps':0}))
        config.update({k:v for k,v in step.items() if k in ('kbps','delay_ms','loss_pct')})
        import math
        for field,maximum in (('kbps',1_000_000),('delay_ms',2000),('loss_pct',25)):
            value=config.get(field,0)
            if isinstance(value,bool) or not isinstance(value,(int,float)) or not math.isfinite(value) or not 0 <= value <= maximum:
                raise ValueError('Parámetros de red fuera de rango')
        config['kbps']=int(config.get('kbps',0));config['delay_ms']=int(config.get('delay_ms',0))
        name=PROFILES.get(key,{}).get('name','Normal')
        if 'profile' not in step:
            name=f"Retardo {config.get('delay_ms',0)} ms · pérdida {config.get('loss_pct',0)} %"
        out.append(dict(config,seconds=duration,step_name=name))
    if sum(s['seconds'] for s in out)>120: raise ValueError('Un ciclo no puede superar 120 segundos')
    return out


class Experiments:
    def __init__(self, controller):
        import threading
        self.controller=controller;self.jobs={};self.lock=threading.RLock()

    def start(self, device, profile, seconds, steps=None):
        import time
        if profile not in PROFILES or not 5 <= seconds <= 120: raise ValueError('Perfil o duración no válidos')
        if steps is not None and profile!='chaos': raise ValueError('La secuencia personalizada requiere Caos programado')
        sequence=validate_steps(steps if steps is not None else PROFILES[profile]['steps']) if ('steps' in PROFILES[profile] or steps is not None) else None
        with self.lock:
            job={'device':device,'profile':profile,'start':time.monotonic(),'duration':seconds,'steps':sequence,'index':-1}
            self.jobs[device.mac]=job
            try: self._apply(job,0)
            except Exception:
                self.jobs.pop(device.mac,None);raise
        return {'ok':True}

    def _apply(self, job, index):
        import time
        d=job['device'];remaining=max(.1,job['duration']-(time.monotonic()-job['start']))
        if job['steps']:
            step=job['steps'][index]
            if step.get('kick'): result=self.controller.kick(d.ip,d.mac,expires_in=remaining)
            elif not step.get('kbps') and not step.get('delay_ms') and not step.get('loss_pct'):
                result=self.controller.watch(d.ip,d.mac,expires_in=remaining)
            else: result=self.controller.limit(d.ip,d.mac,step.get('kbps',0),delay_ms=step.get('delay_ms',0),loss_pct=step.get('loss_pct',0),expires_in=remaining)
        else:
            result=apply_profile(self.controller,d,job['profile'],remaining)
        if not result.get('ok'): raise RuntimeError(result.get('error','No se pudo aplicar el paso'))
        job['index']=index
        d.lab_state=self.status(d.mac)

    def status(self, mac):
        import time
        with self.lock:
            job=self.jobs.get(mac)
            if not job:return None
            elapsed=max(0,time.monotonic()-job['start']);steps=job['steps']
            phase=elapsed % sum(s['seconds'] for s in steps) if steps else elapsed
            index=0;boundary=steps[0]['seconds'] if steps else job['duration']
            while steps and phase>=boundary and index<len(steps)-1:
                index+=1;boundary+=steps[index]['seconds']
            return {'profile':job['profile'],'remaining':max(0,int(job['duration']-elapsed)),
                    'phase':steps[index]['step_name'] if steps else PROFILES[job['profile']]['name'],
                    'step':index+1,'steps':len(steps) if steps else 1,
                    'next_change_seconds':max(0,int(min(boundary-phase,job['duration']-elapsed)))}

    def tick(self):
        import time
        errors=[]
        with self.lock:
            for mac,job in list(self.jobs.items()):
                if not job['device'].address_current:
                    self.controller.restore(mac);self.jobs.pop(mac,None)
                    errors.append((mac,'Experimento cancelado: asociación IP/MAC no vigente'));continue
                elapsed=time.monotonic()-job['start']
                if elapsed>=job['duration']:
                    self.controller.restore(mac);job['device'].lab_state=None;self.jobs.pop(mac,None);continue
                if not job['steps']:continue
                phase=elapsed % sum(s['seconds'] for s in job['steps']);index=0;boundary=job['steps'][0]['seconds']
                while phase>=boundary and index<len(job['steps'])-1:index+=1;boundary+=job['steps'][index]['seconds']
                if index!=job['index']:
                    try:self._apply(job,index)
                    except Exception as exc:
                        self.controller.restore(mac);self.jobs.pop(mac,None);errors.append((mac,str(exc)))
                job['device'].lab_state=self.status(mac)
        return errors

    def cancel(self, mac):
        with self.lock:
            job=self.jobs.pop(mac,None)
            if job:job['device'].lab_state=None

    def cancel_all(self):
        for mac in list(self.jobs):self.cancel(mac)
