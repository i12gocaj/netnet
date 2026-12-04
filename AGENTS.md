# Cambios de interfaz

- Antes de dar por terminados cambios en `frontend/`, ejecuta
  `.venv/bin/python tests/run_ui_checks.py`. Usa una base temporal y un navegador
  aislado; no requiere cambios en la red real.
- Mantén la política de nombres en `frontend/js/ui-core.js` y su contrato con
  `Device.name`. El mismo MAC debe tener el mismo nombre en inventario e historial.
- No utilices dimensiones internas de un canvas como medidas CSS. No dibujes
  canvas ocultos: verifica DPR 2 y cambios repetidos de vista.
- Conserva los nodos interactivos del historial cuando cambien los datos y
  cancela respuestas y callbacks pertenecientes a una vista o filtro anterior.
- Los eventos de navegación se vinculan a los botones de `.view-tabs`, no a
  cualquier elemento con `data-view`.
