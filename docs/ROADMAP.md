# Roadmap funcional propuesto

Actualización de la entrega actual: mapa continuo con dominios observados,
secuencias de laboratorio, Detective y vecinos IPv6 básicos
ya disponibles. Detalles en [CONTINUO_2026-11-26.md](CONTINUO_2026-11-26.md).
El radar avanzado se ha retirado. El registro agregado de dominios por MAC,
y las bromas HTTP están descritos en
[DOMINIOS_HTTP.md](DOMINIOS_HTTP.md). El historial completo
«Máquina del tiempo» sigue fuera del alcance.

La prioridad combina valor visible para el usuario, diferenciación y encaje con
la arquitectura actual. No propone inspección TLS ni aumentar la intensidad de
ARP: eso elevaría el riesgo sin mejorar proporcionalmente el producto.

## Prioridad 1 — mayor valor

Actualización 26-11-2026: ya hay diagnóstico básico con evidencia, ficha de
identidad y aprobación/filtros de dispositivos. Quedan pendientes los episodios
de degradación, el historial temporal y las políticas de router de esta tabla.

| Funcionalidad | Valor | Implementación recomendada |
| --- | --- | --- |
| Diagnóstico automático «Wi-Fi, router, ISP o dispositivo» | Convierte métricas técnicas en una respuesta accionable cuando Internet va mal. | Correlacionar RTT gateway/internet, pérdida, jitter, throughput y auditoría; explicar causa probable, confianza y acción sugerida. Guardar episodios de degradación. |
| Historial 24 h / 7 d / 30 d | Permite saber cuándo empezó un problema y comparar antes/después. | Tablas de muestras agregadas en SQLite, resolución 1 min/15 min/1 h, retención y gráficos con zoom. Registrar cortes, cambios de gateway y speedtests. |
| Integraciones de router no intrusivas | Mejora precisión, alcance a VLAN/IPv6 y elimina la necesidad de MITM para consumo. | Capa de adaptadores: OpenWrt, UniFi, SNMP y después HGU/O2. Preferir contadores/flows del gateway; usar ARP solo como fallback explícito. UniFi y otros gateways ya basan sus vistas de tráfico en datos que atraviesan el gateway. |
| Políticas para dispositivos nuevos | Amplía la aprobación y ficha ya disponibles. | Alertas y cuarentena solo cuando un adaptador de router permita bloquear de forma segura. Firewalla demuestra el valor del patrón de cuarentena y liberación. |
| Grupos y perfiles | Hace manejables redes con familias, IoT, invitados y trabajo. | Grupos persistentes, icono/color, acciones colectivas y precedencia clara dispositivo > grupo. Perfiles iniciales: Trabajo, Gaming, Niños, IoT e Invitados. |

## Prioridad 2 — producto más útil a diario

| Funcionalidad | Valor | Implementación recomendada |
| --- | --- | --- |
| Reglas con horario | Control parental, horas de trabajo y ventanas de actualización IoT. | Motor local de horarios con zona horaria, vista de próximas acciones y botón «saltar hoy». Ejecutar bloqueos persistentes mediante router; no dejar ARP spoofing programado sin supervisión. |
| Alertas locales y opcionales | El usuario no tiene que mirar el panel para enterarse de un corte o dispositivo nuevo. | Notificaciones macOS primero; conectores opcionales ntfy/Telegram después. Deduplicación y silencio nocturno. |
| Speedtest completo | Diagnóstico más fiable de conexión y bufferbloat. | Progreso y cancelación, subida opcional, latencia/jitter en reposo y bajo carga, historial y ejecución programada solo cuando la red esté ociosa. |
| Línea temporal filtrable | Facilita investigar cambios y fallos. | Eventos online/offline, cambio de IP/gateway, cortes DHCP/Internet, controles, puertos y speedtests; filtros y exportación CSV/JSON. Fing usa precisamente una timeline para estado de dispositivos, cortes y análisis de ancho de banda. |
| Comparador de consumo | Responde «qué ha cambiado desde ayer». | Ranking por intervalo, delta frente al periodo anterior, detección de consumo anómalo y presupuesto por grupo. Requiere adaptador de gateway para medición continua fiable. |

## Prioridad 3 — alcance prosumer

| Funcionalidad | Valor | Implementación recomendada |
| --- | --- | --- |
| IPv6 y varias subredes/VLAN | Evita inventarios incompletos en redes modernas. | NDP, vecinos IPv6, adaptadores de router y selector de redes; nunca hacer barridos exhaustivos de IPv6. |
| Topología de red | Hace visible qué equipo cuelga de qué AP/switch. | LLDP/SNMP/API del controlador, con vista router → switch/AP → cliente. Sin esa evidencia, mostrar solo relaciones confirmadas. |
| Salud Wi-Fi | Distingue mala cobertura de congestión de Internet. | RSSI, banda, canal, PHY rate, roaming y airtime cuando el AP/router los exponga; recomendaciones de canal y ubicación con evidencia. |
| Flujos y categorías respetando privacidad | Explica si el consumo es vídeo, backup, gaming, etc. | NetFlow/IPFIX o API del gateway, metadatos L3/L4 y DNS opcional. No descifrar TLS. UniFi muestra el valor de flujo, bytes, duración, riesgo y política aplicada. |
| Exportación y API local documentada | Permite Home Assistant, Grafana y automatizaciones. | API versionada de solo lectura, token local, export CSV/JSON e integración Prometheus opcional. |

## Orden de construcción sugerido

1. Historial + episodios de degradación.
2. Diagnóstico automático apoyado en ese historial.
3. Primer adaptador de router (el modelo que use el usuario principal).
4. Dispositivos nuevos, grupos y perfiles.
5. Horarios y alertas.
6. IPv6/topología/flows según los datos que permita el adaptador.

Referencias de producto consultadas: [identificación y tráfico de
UniFi](https://help.ui.com/hc/en-us/articles/12570783535383-UniFi-Gateway-Traffic-and-Device-Identification),
[flujos de UniFi](https://help.ui.com/hc/en-us/articles/32201256219799-Traffic-Flows-and-Traffic-Logging-in-UniFi-Network),
[Smart Queue de Firewalla](https://help.firewalla.com/hc/en-us/articles/360056976594-Firewalla-Feature-Smart-Queue),
[cuarentena de dispositivos nuevos](https://help.firewalla.com/hc/en-us/articles/360058853313-Firewalla-New-Device-Quarantine),
[timeline de Fing](https://help.fing.com/hc/en-us/articles/18357551035804-Timeline-of-Events)
y [análisis de ancho de banda de Fing](https://help.fing.com/hc/en-us/articles/4418457731474-Bandwidth-Analysis).
