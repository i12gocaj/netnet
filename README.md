# Netnet

**Controla los dispositivos de tu red local desde un dashboard para macOS.**

A veces quieres saber quién está usando la red. Otras, que un equipo deje de navegar, que una descarga no se lleve todo el ancho de banda o comprobar qué pasa cuando una conexión empieza a fallar. Hice Netnet para tener esas herramientas a mano, en una sola pantalla.

Se ejecuta en tu Mac y lo manejas desde el navegador. Arriba tienes la salud de la conexión. Abajo, los dispositivos y sus controles.

![Netnet en ejecución, con métricas reales, inventario y botones de control por dispositivo](docs/github-preview/screenshots/dashboard-escritorio.png)

*Capturas de la aplicación en uso y en modo completo. Los nombres de equipos, IP, MAC, dominios y detalles identificativos de la actividad están anonimizados. Las métricas, estados y registros proceden de una red real.*

## Elige un equipo y toma el control

Los botones aparecen en la tarjeta de cada dispositivo disponible. El modo completo requiere permisos de administrador.

- **Echar.** Interrumpe el acceso IPv4 del equipo para impedirle navegar por esa vía hasta que lo restaures. El dispositivo puede conservar conectividad por IPv6.
- **Limitar.** Pone un techo de velocidad al tráfico IPv4 del equipo. Puedes elegir un valor rápido o ajustarlo con el deslizador. Viene bien cuando una descarga está acaparando la conexión.
- **Prioridad.** Da margen a un dispositivo reduciendo la velocidad de los otros equipos disponibles. Netnet conserva los controles que ya estuvieran aplicados. Al restaurar el equipo prioritario, libera también a los que había frenado para darle prioridad.
- **Medir.** Muestra la velocidad y los bytes acumulados del equipo durante una medición de hasta tres minutos. Desde su ficha puedes consultar las IP remotas, puertos y protocolos que se observan.
- **Auditar consumo.** Mide varios equipos y ordena el inventario por consumo acumulado para localizar quién está moviendo más datos. Se detiene automáticamente tras dos minutos y admite hasta 32 equipos por tanda.
- **Restaurar y Liberar todo.** Puedes retirar el control de un equipo o deshacer los controles de toda la sesión. Liberar todo también cancela los experimentos y pausa la observación continua.

![Ajuste de un límite de ancho de banda en la aplicación real](docs/github-preview/screenshots/limitar.png)

## Reconoce qué hay conectado

El inventario reúne los dispositivos que Netnet ha descubierto y los que recuerda de sesiones anteriores. Su estado refleja si han respondido recientemente.

Puedes buscar por nombre, IP, MAC o modelo, asignar alias, marcar los equipos que reconoces y filtrar los aprobados, los pendientes, los desconocidos o los que tienen IPv6. La exportación JSON permite guardar una copia del inventario.

La ficha de cada equipo muestra sus direcciones, fabricante, nombre y modelo anunciados, servicios y fuentes de identificación. Netnet explica qué señales ha usado para proponer el tipo de dispositivo.

<details>
<summary>Ver la ficha de un dispositivo en escritorio</summary>

![Ficha real de un dispositivo con sus identificadores anonimizados](docs/github-preview/screenshots/dispositivo.png)

</details>

También tienes herramientas para investigar y gestionar los equipos.

- **Ver puertos** comprueba una selección de puertos habituales y señala los que conviene revisar.
- **Detective** recoge pistas de los servicios accesibles, como banners SSH, información HTTP y certificados TLS.
- **Wake-on-LAN** envía una señal de encendido a equipos compatibles que tengan activada esa función.
- **Radar ARP** avisa si cambia la MAC que Netnet ve para el router. Un cambio de router también puede producir ese aviso.
- **Actividad** conserva los eventos de descubrimiento y las acciones realizadas.

## Mira las conexiones y los dominios

El historial guarda los dominios asociados a cada dispositivo, con su primera y última observación. Puedes filtrar por equipo, dominio, protocolo y evidencia, ir al dispositivo en el inventario y abrir un mapa de relaciones.

La **observación continua** incorpora progresivamente los equipos disponibles y permite pausar y reanudar la captura. El registro queda guardado en el Mac hasta que decidas borrarlo.

![Historial real de dominios, con nombres y direcciones anonimizados](docs/github-preview/screenshots/historial.png)

<details>
<summary>Ver un dominio filtrado y su mapa de dispositivos</summary>

![Filtro y mapa de relaciones de un dominio del historial real, anonimizado](docs/github-preview/screenshots/mapa.png)

</details>

Cada registro indica de dónde procede la pista. DNS se muestra como candidato. Un nombre visto en SNI de TLS o en una cabecera HTTP aparece como observado en una conexión. La información visible depende del tráfico que alcance al Mac y del cifrado utilizado. Para IPv6, la captura es pasiva.

## Prueba cómo responde un equipo cuando la red falla

El laboratorio aplica condiciones temporales al tráfico IPv4 de un dispositivo. Puedes elegir la duración, ver la cuenta atrás y cancelarlo antes de que termine.

| Perfil | Qué provoca |
| --- | --- |
| Pausa dramática | Interrumpe el acceso IPv4 durante unos segundos. |
| Viaje a 1998 | Limita la conexión a 56 Kbps compartidos entre subida y bajada. |
| Lag de jefe final | Añade 250 ms de retardo por sentido. |
| Wi-Fi de cartón | Introduce un 2 % de pérdida de paquetes. |
| Caos programado | Alterna condiciones normales, pausa, retardo y conexión lenta. Puedes editar sus pasos. |
| Montaña rusa de lag | Hace subir y bajar el retardo. |
| Pérdidas por ráfagas | Alterna periodos estables con ráfagas de pérdida de paquetes. |

![Perfiles del laboratorio en el panel real de Netnet](docs/github-preview/screenshots/laboratorio.png)

La función **Broma HTTP** permite redirigir las peticiones HTTP a una URL o sustituir imágenes mediante una URL o un archivo. Funciona con HTTP sin cifrar sobre IPv4 y puerto 80. Las conexiones HTTPS, HSTS e IPv6 quedan fuera de ese efecto.

<details>
<summary>Ver los ajustes de la prueba HTTP</summary>

![Configuración de la prueba HTTP en la interfaz real](docs/github-preview/screenshots/http.png)

</details>

## Comprueba cómo va la conexión

Las gráficas muestran la descarga y la subida de la interfaz del Mac. Las sondas de latencia comparan la respuesta del router y la de Internet, junto con la variación de latencia y la pérdida de paquetes.

El índice de saturación, de 0 a 100, combina el aumento de latencia bajo carga, la pérdida y el uso de ancho de banda. También puedes lanzar un **Speedtest** de descarga para medir la conexión en ese momento.

## Arrancar en el Mac

Netnet está pensado para **macOS**, se ha probado en **Apple Silicon** y requiere **Python 3.11 o posterior**. Puede usar la base local de fabricantes de `nmap`, que puedes instalar con `brew install nmap`.

```bash
git clone https://github.com/i12gocaj/netnet.git
cd netnet
./run.sh
```

El lanzador prepara las dependencias, pide permisos de administrador y abre el panel en [127.0.0.1:8787](http://127.0.0.1:8787). También puedes hacer doble clic en `netnet.command` desde Finder.

Para usar la monitorización sin permisos de administrador:

```bash
./run.sh --monitor
```

Para detener Netnet, pulsa **Ctrl+C** en la terminal. Al cerrarse normalmente, retira los controles de red de la sesión.

## Cómo funciona por dentro

Netnet descubre los dispositivos mediante ARP, sondas de red, Bonjour y UPnP. Para controlar el tráfico IPv4, utiliza ARP spoofing para situar al Mac en el recorrido del tráfico o interrumpirlo, según la acción elegida. Los límites, retardos y pérdidas se aplican mediante PF y dummynet de macOS. Las pruebas HTTP utilizan una redirección local temporal.

Está pensado para administrar tu propia red y aprender con equipos autorizados en un laboratorio local. La API de control se usa desde el propio Mac.

El backend está hecho con **Python y FastAPI**. **SQLite** guarda el inventario, los alias, los eventos y los dominios. La interfaz utiliza **HTML, CSS y JavaScript**, con actualizaciones por WebSocket. La base de datos de cada instalación se conserva localmente.

## Desarrollo

Con las dependencias instaladas, puedes abrir una demo con datos sintéticos y una base temporal:

```bash
PYTHONPATH=. .venv/bin/python tests/preview_server.py
# Abre http://127.0.0.1:8878
```

Las comprobaciones de interfaz usan un navegador aislado y una base temporal:

```bash
.venv/bin/python tests/run_ui_checks.py
```

Tienes más detalles en la documentación de [interfaz](docs/RENDIMIENTO_INTERFAZ.md), [laboratorio](docs/LABORATORIO_2026-11-26.md) y [dominios y HTTP](docs/DOMINIOS_HTTP.md).
