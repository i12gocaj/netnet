# Fluidez y regresiones de interfaz

## Fallo reproducido

En DPR 2, `charts.fit` reutilizaba el tamaño interno de un canvas oculto como si
fueran píxeles CSS. Cada ajuste volvía a multiplicarlo por DPR. Una sparkline de
320×64 pasaba a 1280×256 y después a 5120×1024 en dos actualizaciones. Dibujar el
HUD oculto al consultar el historial provocaba crecimiento de memoria y bloqueos.

Ahora los gráficos solo usan medidas CSS reales y no reservan ni dibujan cuando
su rectángulo es cero. El HUD se actualiza al volver a inventario y al redimensionar,
con DPR y viewport en la clave de dibujo. No se calculan ni pintan inventario,
eventos o gráficos mientras su vista está oculta.

## Cambios

- Los snapshots se agrupan en `requestAnimationFrame`, conservando el último.
  La pestaña oculta suspende el render y reanuda con los datos recientes.
- Inventario y gráficos evitan repeticiones con datos idénticos. El orden por
  consumo se usa durante la auditoría explícita; la observación continua no hace
  bailar las tarjetas por cambios constantes de consumo.
- Las barras de consumo animan `transform`, sin cambiar su anchura en cada frame.
- El historial conserva cada fila y su botón por MAC/dominio. Solo cambia los
  textos necesarios, reutiliza el formateador de fechas y limita la caché a la página.
- El grafo se dibuja cuando se despliega, con su propio caché de contenido.
- La navegación usa únicamente los botones de `.view-tabs`, conserva el scroll
  por vista y cancela peticiones/callbacks de vistas y filtros anteriores.
- Los nombres se definen en `ui-core.js`; su contrato con el inventario Python
  tiene pruebas, incluidos nombres anteriores basados en IP y alias explícitos.

## Comprobación repetible

Ejecuta **probar-interfaz.command**, o:

```bash
.venv/bin/python tests/run_ui_checks.py
```

Necesita Node/npx y el navegador de Playwright. Usa el wrapper de Codex si está
instalado, o `@playwright/cli`. Se puede elegir otro ejecutable mediante
`NETNET_PLAYWRIGHT_CLI`. No requiere sudo. Si el puerto 8878 está ocupado, falla
sin detener ese proceso. El preview usa una base temporal y dobles de las
operaciones de red; el proceso habitual de Netnet sigue independiente.

La comprobación ejecuta 91 pruebas Python, las regresiones Node de canvas e
identidad/render, y `tests/ui_regression.browser.js` en un navegador aislado.
El registro se guarda en `output/ui-performance/` y el runner cierra sus procesos.

La regresión de navegador cubre DPR 2, 207 equipos simulados, 200 filas visibles
de una base con 500 dominios, 50 cambios de vista con scroll a 1100 px, conservación
de foco al actualizar datos, respuestas retardadas, pestaña oculta, nombres
compartidos entre vistas y ancho móvil. Comprueba que no crezcan los canvas ni se
modifique el inventario oculto. En la ejecución registrada, no hubo errores de
JavaScript, desbordamiento horizontal ni respuestas antiguas aplicadas. El intervalo
entre frames del percentil 95 fue 16,8 ms en la prueba headless local; es una
medición de ese escenario y equipo, no una garantía para cualquier carga.

`AGENTS.md` exige esta comprobación antes de finalizar futuras modificaciones de
la interfaz. Se conserva el caso de nombres que motivó la regresión anterior.
