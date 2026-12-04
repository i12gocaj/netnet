# Dominios guardados y bromas HTTP

Esta actualización sustituye el mapa basado en IPs por un registro de dominios
deduplicado y retira el radar avanzado. La protección interna del gateway y de
IP duplicadas se conserva para aplicar controles sobre asociaciones válidas.

## Dominios por dispositivo

**Historial de dominios** muestra un dominio por MAC, primera y última observación,
fuentes y protocolos. Se puede filtrar por dispositivo, nombre, protocolo y tipo
de evidencia. El grafo y las filas priorizan nombres y no muestran las IPs de
destino. La lista aparece primero y el grafo se abre desde «Ver mapa de conexiones». La ficha permite consultar los dominios incluso de un equipo offline.

Los dispositivos sin identificar usan el mismo nombre «Dispositivo xx:xx:xx»
en el inventario y el historial. «Ver en inventario» busca la MAC completa y
restablece los filtros para localizarla. Si una MAC solo permanece en el registro
guardado, se etiqueta «Solo en el historial»; no se presenta como un equipo actual.

Los nombres se guardan en SQLite local, sin caducidad, y se conservan al pausar,
cerrar el navegador o reiniciar Netnet. El botón de borrar elimina todos los
dominios del dispositivo seleccionado o de todos si no hay uno seleccionado;
los otros filtros no limitan el borrado. Una captura activa puede volver a
registrar observaciones posteriores. No recupera dominios anteriores a esta
actualización que ya hayan desaparecido de la captura en memoria.

Se persisten únicamente MAC, dominio, primera/última observación y fuentes; no
URLs, rutas de páginas, credenciales ni contenido de tráfico. No se cuentan
paquetes como visitas. SNI/HTTP es un nombre observado en una conexión, que puede
ser actividad de fondo. DNS indica un candidato, no una visita demostrada.
DoH, ECH y parte de QUIC pueden ocultar los nombres. El usuario puede separar
estas evidencias con un filtro. Los subdominios distintos siguen siendo distintos.

La captura agrega en memoria y un escritor independiente guarda cada segundo,
sin depender de la pestaña abierta. La cola tiene un máximo de 8192 pares; los
fallos de disco se reintentan y se muestran en pantalla. Los archivos SQLite se
protegen con permisos 0600 y la API del registro solo acepta consultas locales.
La captura de flujos sin dominio sigue limitada a 15 minutos en RAM; no se
convierten direcciones IP desconocidas en supuestos nombres de webs.

## Broma HTTP

En un equipo disponible, **broma HTTP** permite:

- Redirigir peticiones HTTP a una URL fija.
- Cambiar etiquetas `img`/`picture` de páginas HTTP y respuestas de imagen HTTP
  por una URL o un archivo PNG/JPEG/GIF/WebP/AVIF de hasta 2 MiB.

La duración es de 5–120 segundos. Restaurar, Liberar todo y cerrar Netnet cancelan
la prueba. Al caducar, el dispositivo vuelve al mapa si este sigue activo.
No se guardan la URL elegida, la imagen ni el contenido proxy en SQLite.

Solo se redirige **TCP/80 IPv4 del equipo seleccionado** al listener local.
No se interceptan TLS, HTTPS, HSTS ni IPv6. Las conexiones ya establecidas y la
caché del navegador pueden conservar el comportamiento anterior. JavaScript,
contenido comprimido, CSP, páginas grandes o aplicaciones que cambien imágenes
dinámicamente pueden limitar la sustitución. El proxy necesita resolver el host
HTTP original para reenviar el contenido; no modifica la configuración DNS.

Hay un máximo de ocho pruebas y 16 conexiones de proxy simultáneas, con límites
de tiempo y de 2 MiB por cuerpo. Se exige IP de origen autorizada para aceptar
conexiones; CONNECT y destinos de loopback/metadatos se rechazan. Las reglas se
cargan únicamente en el anchor propio de Netnet. Las redirecciones usan no-store
y no envían formularios al destino como POST.

TLS proporciona integridad/confidencialidad; HSTS hace que el navegador utilice
HTTPS directamente. Véase [Mozilla: HSTS](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Strict-Transport-Security).

## Pruebas de esta actualización

- 91 pruebas Python, regresión del gráfico JavaScript, sintaxis y dependencias.
- SQLite real: reinicio, deduplicación, cambio de IP/MAC, fuentes combinadas,
  filtros, paginación, borrado, fallo de disco y escritor sin navegador.
- Servidor HTTP y proxy locales reales: HTML/picture, imágenes por URL/archivo,
  redirecciones, formularios, límites, caducidad y cancelación/emergencia.
- El parser nativo `pfctl -n` acepta las reglas HTTP y dummynet combinadas sin
  cargar reglas ni alterar la red. La navegación HTTP de `192.168.0.12` no se ha
  comprobado físicamente en esta actualización.
- Captura real de HTTPS propio del Mac: SNI `example.com`, atribución por MAC,
  escritura en SQLite, reapertura y deduplicación: 6/6 comprobaciones.

Informes actuales: `output/domains-http/`. Los informes anteriores en
`output/continuous/` corresponden a la entrega previa y no sustituyen estas pruebas.
