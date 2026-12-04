# Auditoría técnica de netnet

Fecha: 2026-08-06

## Alcance

Se revisaron todos los archivos propios de la aplicación: backend Python,
frontend HTML/CSS/JavaScript, lanzadores shell, dependencias, documentación,
esquema SQLite e imágenes. Se excluyeron `.venv/` y `backend/__pycache__/` por
ser dependencias y artefactos generados. La base de datos se inspeccionó solo
en cuanto a esquema, volumen y permisos; el contenido privado no se volcó.

La aplicación corre normalmente como root y modifica ARP, forwarding, PF y
dummynet. Por tanto, sus invariantes principales son: no generar tráfico de
control sin límite, no tocar reglas de otras aplicaciones, restaurar el estado
original aun después de un fallo, y no aceptar órdenes privilegiadas desde la
red o desde otro origen web.

## Problemas corregidos

| Prioridad | Problema | Corrección |
| --- | --- | --- |
| Crítica operativa | La auditoría añadía todos los objetivos de golpe y el bucle ARP los reafirmaba en una ráfaga cada 2 s. | Alta escalonada, máximo 4 objetivos/s, máximo 32 equipos por tanda, bloqueo contra auditorías simultáneas y caducidad automática. |
| Alta | PF cargaba un ruleset principal formado solo por las líneas de netnet y podía eliminar reglas dinámicas del sistema. | Las reglas viven únicamente en `com.apple/netnet`, bajo los anchors wildcard nativos de macOS. |
| Alta | La limpieza ejecutaba `dnctl flush`, borrando pipes ajenos. | Rango propio `62000-62099` y borrado selectivo. |
| Alta | Una API ejecutada como root podía quedar accesible al cambiar `NETNET_HOST`, y los POST sin Origin eran susceptibles a abuso desde otra web. | API privilegiada limitada a loopback, comprobación same-origin para navegador y validación equivalente en WebSocket. |
| Alta operativa | Si no se podía activar forwarding, la aplicación podía seguir con el MITM y cortar tráfico. | Las operaciones fallan antes de envenenar ARP y restauran cualquier cambio parcial. |
| Media | Un `LOCATION` SSDP podía apuntar a otro host y provocar SSRF desde el proceso privilegiado. | Solo se consulta HTTP(S) en la misma IP que respondió por SSDP, también después de redirecciones. |
| Media | Un CIDR grande podía expandirse a decenas de miles de solicitudes ARP. | Barridos root y sin root limitados a 512 hosts; el escaneo manual tiene exclusión mutua y cooldown. |
| Media | Parar la auditoría global también paraba mediciones individuales previas. | Se mantiene el conjunto exacto de miembros de cada auditoría global. |
| Media | Un cambio de IP por DHCP detenía la métrica o perdía sus acumulados. | Retarget coordinado de Controller y Meter conservando los totales. |
| Media | El speedtest usaba una única descarga de 25 MB y un ping ICMP; era corto en fibra rápida y frágil si ICMP estaba bloqueado. | Rampa adaptativa 100 KB–100 MB, dos muestras por tamaño, percentil 90, TTFB HTTP mediano, cache-busting y límites de 25 s/250 MB. |
| Baja | Un pico histórico dejaba el indicador de uso casi insensible para siempre. | Pico móvil de los últimos dos minutos. |
| Baja/privacidad | La base SQLite con inventario doméstico era legible por otros usuarios locales. | Permisos `0600`, WAL/busy timeout y exclusión de Git. |
| Baja | `zeroconf` se usaba pero no figuraba en dependencias. | Dependencia declarada y rangos de versiones acotados. |

## Segunda pasada: rendimiento, velocidad y alcance

| Superficie | Bug o cuello de botella | Resultado |
| --- | --- | --- |
| Monitor de salud | Los pings se ejecutaban dentro del bucle de throughput y podían congelar varios segundos las muestras de 1 s. | Pings asíncronos en un pool independiente; el contador de interfaz nunca espera a ICMP. |
| Descubrimiento | DNS inverso esperaba hasta 0,6 s por equipo, de forma secuencial, y reenviaba trabajos duplicados. | Resolución por lotes, caché positiva/negativa y una sola tarea pendiente por IP. |
| Latencia por dispositivo | Se hacía ping a todos los equipos uno detrás de otro; una red grande podía retrasar el siguiente escaneo durante minutos. | Lotes rotativos de 24 equipos, ocho trabajadores y límite temporal global. |
| Airtime Wi-Fi | Cada refresco de 18 s ejecutaba un ARP/ping-sweep completo. | Refresco pasivo cada 18 s y barrido activo como máximo cada 60 s; durante una auditoría no se emiten barridos ni RTT por equipo. |
| Persistencia | Había un `SELECT`, `UPDATE/INSERT` y `COMMIT` por dispositivo mientras el estado estaba bloqueado. | Un `SELECT` por lotes y un `executemany` en una transacción, fuera del lock. En una copia de 85 dispositivos pasó de 26,54 ms a 0,73 ms (36,3× en esta máquina). |
| WebSocket/SQLite | Cada cliente repetía snapshots y consultas de eventos casi simultáneas. | Caché corta del payload, caché invalidable de eventos y contador real de nuevos dispositivos en 24 h. |
| Escaneo de puertos | Varias peticiones podían abrir cientos de sockets concurrentes y repetir inmediatamente el mismo trabajo. | Máximo dos escaneos simultáneos y caché de 60 s por MAC+IP. |
| Controles | Acciones concurrentes podían intercalar cambios de ARP, PF, pipes y forwarding. | Transiciones serializadas en API y Controller. |
| mDNS | Los objetos `ServiceBrowser` no se conservaban explícitamente y podían dejar de descubrir servicios. | Referencias persistentes y cancelación limpia al cerrar. |
| Gráfico de tráfico | Al dibujar subida se limpiaba el canvas y desaparecía la curva de descarga. | Una sola limpieza y dos trazos; prueba JavaScript de regresión. |
| Ranking de consumo | Las barras no se recalculaban si solo cambiaba el máximo de otro dispositivo. | El máximo forma parte de la firma de renderizado. |
| Arranque | `netnet.command` prometía primera ejecución automática, pero fallaba si `.venv` no existía. | Ahora crea el entorno e instala/actualiza dependencias igual que `run.sh`. |

## Validación realizada

- Ocho pruebas unitarias de aislamiento de auditoría, ARP diferido, escaneo
  pasivo, límites de subred, upsert por lotes, retarget de métricas, validación
  SSDP y rampa del speedtest; una prueba JavaScript del gráfico dual.
- Parseo de todo el Python, `node --check` para ambos JavaScript y `bash -n`
  para los dos lanzadores.
- `pip check` sin dependencias rotas.
- Petición real de 100 KB al endpoint `speed.cloudflare.com/__down`, con tamaño
  completo y medición de TTFB correcta.

No se ejecutó una integración destructiva real de ARP spoofing, PF y dummynet:
requiere root, varios dispositivos de prueba y observar la red desde un segundo
equipo. Esa es la principal limitación de esta auditoría.

## Mejoras recomendadas

1. Sustituir a medio plazo el MITM por telemetría del router (SNMP, API del
   fabricante o contadores por cliente). Es más preciso y elimina el riesgo ARP.
2. Rotar tandas de 32 equipos con la misma duración de muestra si se necesita
   auditar redes mayores, en vez de ampliar el límite de seguridad.
3. Separar el helper privilegiado del servidor web mediante un socket local con
   un protocolo allowlist. El panel no debería necesitar ejecutarse como root.
4. Añadir integración macOS en una red laboratorio: éxito y fallo de PF,
   recuperación tras `SIGKILL`, DHCP durante una auditoría y convivencia con
   VPN/Internet Sharing.
5. Añadir progreso del speedtest por WebSocket, subida opcional, latencia bajo
   carga y cancelación explícita.
6. Empaquetar fuentes web localmente para que el panel funcione sin Internet y
   añadir una Content Security Policy estricta.

La priorización funcional detallada está en [ROADMAP.md](ROADMAP.md).
