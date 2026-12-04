# Laboratorio doméstico y validación

Objetivo de las pruebas físicas indicado por el usuario: `192.168.0.12`.
Wake-on-LAN está desactivado en ese equipo; no se utiliza su despertar como
criterio de éxito.

## Funciones

| Perfil | Efecto | Duración |
| --- | --- | --- |
| Pausa dramática | Interrumpe el acceso IPv4 mediante el control ARP existente | 5–120 s |
| Viaje a 1998 | 56 Kbps compartidos entre los dos sentidos | 5–120 s |
| Lag de jefe final | 250 ms por sentido, hasta 500 ms adicionales de RTT | 5–120 s |
| Wi-Fi de cartón | 2 % de pérdida aleatoria por paquete | 5–120 s |

La interfaz ofrece duraciones de 10, 30, 60 y 120 s. Los temporizadores del
controlador usan reloj monótono y no dependen del navegador. Restaurar y Liberar
todo cancelan el efecto antes de tiempo. Los límites deliberados normales siguen
disponibles, separados de estos perfiles temporales.

El visor de conexiones aprovecha la medición de tres minutos: conserva solo IP
remota, puerto, protocolo, dirección, bytes y hora. Las entradas caducan a los
120 s, con un máximo de 128 por equipo y 50 filas visibles. No almacena payloads.
Con la MAC local conocida descarta las copias de salida de los paquetes que el
Mac reenvía, en vez de dividir siempre los contadores entre dos.

El radar ARP aprende la primera MAC observada del router en la sesión y avisa
si cambia. Una sustitución legítima, redundancia o un ataque pueden producir
esa señal; no demuestra por sí sola suplantación. Mientras haya alerta no se
inician nuevos controles. Aceptar una referencia distinta exige liberar antes
los controles existentes.

## Problemas resueltos al probar en este Mac

- La invocación `arp -an` desde Python devolvía cero entradas, mientras la lectura
  nativa del kernel devolvía vecinos. Se usa ahora la ABI de rutas de Darwin,
  con validación de versión, longitudes, interfaz, subred y MAC individual.
- La salida de `ifconfig` invocada desde Python devolvía una MAC diferente de
  la interfaz real observada por las APIs nativas. La detección usa ahora
  `psutil.net_if_addrs`, incluida la máscara real en formato decimal.
- El objetivo respondía a ICMP aunque no contestaba al ARP de Scapy. La
  resolución admite como alternativa una respuesta ICMP/Ethernet observada en
  la interfaz, con IP origen/destino comprobadas; no se da por válida solo una
  entrada antigua de caché.
- El ensayo inicial buscaba el anchor dummynet en `pfctl -sr`. Se corrigió para
  consultar `pfctl -s dummynet`, que lo muestra separado de las reglas de filtro.
- El controlador reutiliza pipes liberados: ya no agota el rango tras cien
  sesiones sucesivas. Si falla PF o el envío inicial ARP, comunica el error y
  revierte el estado parcial.
- Si una IP gestionada se confirma con otra MAC, se cancela su control y se
  restaura la asociación del propietario actual.
- Una captura que no llega a arrancar hace fallar y restaurar la medición,
  en lugar de anunciar que se está midiendo sin haber abierto BPF.

## Evidencias

- 45 pruebas Python: presencia, identificación, parser de rutas, interfaz nativa,
  perfiles, fallos de PF/ARP, caducidad, aislamiento y reutilización de pipes,
  metadatos de flujos y recepción real de Wake-on-LAN por UDP local.
- Regresión JavaScript del gráfico, sintaxis Python/JavaScript/shell y
  dependencias verificadas.
- Playwright sobre SQLite temporal y un controlador simulado: aplicar perfil,
  restaurar, recargar durante un efecto, caducidad automática y entrada/salida del
  visor de conexiones. Vista de laboratorio a 1440×1000 y 390×844 sin
  desbordamiento horizontal.
- Lectura real: seis vecinos IPv4 y asociación de al menos un nombre/modelo
  anunciado. El objetivo `192.168.0.12` respondió a ping y se observó su MAC en
  la respuesta Ethernet.
- El informe físico se guarda en `output/lab/physical.json`; contiene los pasos
  realmente ejecutados, errores, configuración observada y comprobaciones de
  limpieza. Un paso detenido no equivale a una prueba superada.

Ensayo real completado el 26-11-2026, de 15:49:59 a 15:50:31 (Europe/Madrid):

| Comprobación | Resultado observado |
| --- | --- |
| Comprobaciones del ensayo | 26 de 26 superadas |
| Pausa, módem, lag y pérdida | Los cuatro perfiles aplicados y caducados |
| Configuración leída en dummynet | 56 Kbit/s; 250 ms; `plr 0.020000` |
| Emisión ARP | 82 tramas relevantes observadas, incluidas corte y restauración |
| Medición de conexiones | Tres flujos reales del objetivo observados |
| Ruleset principal PF | Mismo SHA-256 antes y después |
| Reenvío y redirects | Valores anteriores restaurados, ambos eran `1` |
| Limpieza | Sin objetivos ni pipes reservados residuales |
| Wake-on-LAN por UDP local | 102 bytes recibidos, paquete correcto |

El runtime ejecutó los mismos módulos de backend que el workspace, verificados
por sus hashes en `output/lab/completion.json`. No se midió el caudal de Internet
desde el propio objetivo ni se validó estadísticamente su pérdida de paquetes.
La caducidad se configuró a cinco segundos; la finalización observada fue de
unos 6,2–6,3 s por perfil, incluida la restauración ARP.

Para repetir el ensayo físico, con el objetivo encendido y conectado:

```bash
sudo .venv/bin/python tests/live_lab.py --target 192.168.0.12
```

El ensayo compara las reglas principales y los ajustes de reenvío antes y
después, aplica cada perfil durante cinco segundos y comprueba la caducidad.
Conserva las reglas de otras aplicaciones. El proceso elevado puede necesitar
ejecutarse desde Terminal si macOS restringe el acceso al Escritorio; para esta
sesión también se preparó un runtime temporal privado con copia de los módulos
y manifiesto de sus hashes, sin cambiar permisos de privacidad.

## Límites prácticos

Los controles actúan sobre IPv4 en el mismo segmento y dependen de que la red y
los clientes acepten ARP. No bloquean una conexión IPv6 paralela. Cambiar de red
requiere reiniciar Netnet. Los timers no sobreviven a SIGKILL, apagados ni cuelgues
del sistema; el arranque recupera el estado de forwarding registrado, mientras
que los vecinos pueden necesitar reaprender ARP tras un cierre abrupto.

Observar ARP emitido y configuración de PF/dummynet comprueba el mecanismo en el
Mac, pero la experiencia de Internet vista por el objetivo necesita observación
en ese dispositivo. El informe distingue ambas cosas. No se afirma el despertar
físico de un equipo que tiene Wake-on-LAN desactivado.
