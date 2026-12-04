/* Ejecutar con playwright-cli run-code --filename tests/ui_regression.browser.js.
 * Solo usa preview_server.py con DOMAINS=500, DEVICES=200 y UNNAMED=1.
 * No aplica controles ni lee la base de datos real.
 */
async (page) => {
  const assert=(condition,message)=>{if(!condition)throw new Error(message);};
  assert(new URL(page.url()).origin==='http://127.0.0.1:8878','Solo se permite el preview temporal');
  const errors=[];
  page.on('pageerror',error=>errors.push(error.message));
  await page.addInitScript(()=>{
    Object.defineProperty(window,'devicePixelRatio',{get:()=>2,configurable:true});
    window.__uiRegression={chartCalls:0,hiddenInventoryMutations:0};
  });
  await page.setViewportSize({width:1512,height:540});
  await page.reload();
  const inventory=page.getByRole('button',{name:'Inventario',exact:true});
  const history=page.getByRole('button',{name:'Historial de dominios',exact:true});
  const search=page.getByRole('searchbox',{name:'Filtrar por dominio observado'});
  const privateMac='6e:63:b9:22:2d:5c';
  await page.locator(`[data-mac="${privateMac}"] .dev-name`).waitFor();
  assert(await page.locator('#device-list [data-mac]').count()>=200,'Falta la carga de prueba de 200 equipos');
  assert(await page.locator(`[data-mac="${privateMac}"] .dev-name`).textContent()==='Dispositivo 22:2d:5c','Nombre incoherente en inventario');
  const baseline=await page.evaluate(()=>{
    for(const key of ['gauge','dualSpark','spark']){
      const original=Charts[key];Charts[key]=(...args)=>{window.__uiRegression.chartCalls++;return original(...args);};
    }
    return [...document.querySelectorAll('canvas')].map(c=>[c.id,c.width,c.height]);
  });
  await history.click();
  await page.locator('.connection-row').nth(199).waitFor();
  await page.evaluate(()=>{
    window.__uiRegression.chartCalls=0;
    window.__uiRegression.observer=new MutationObserver(records=>{window.__uiRegression.hiddenInventoryMutations+=records.length;});
    window.__uiRegression.observer.observe(document.querySelector('#inventory-view'),{subtree:true,attributes:true,childList:true,characterData:true});
  });
  await page.waitForTimeout(2200); // Dos snapshots y una consulta de historial.
  const hidden=await page.evaluate(()=>({
    dimensions:[...document.querySelectorAll('canvas')].map(c=>[c.id,c.width,c.height]),
    chartCalls:window.__uiRegression.chartCalls,mutations:window.__uiRegression.hiddenInventoryMutations,
  }));
  assert(JSON.stringify(hidden.dimensions)===JSON.stringify(baseline),'Crecimiento de canvas al ocultar el HUD Retina');
  assert(hidden.chartCalls===0,'Se dibujan gráficos ocultos');
  assert(hidden.mutations===0,'Se modifica el inventario oculto');
  await page.evaluate(()=>window.__uiRegression.observer.disconnect());

  // Cambiar solo la fecha de una fila no debe recrear el botón enfocado.
  await page.evaluate(()=>{
    const row=document.querySelector('.connection-row');
    window.__uiRegression.focusButton=row.querySelector('button');window.__uiRegression.focusButton.focus();
    window.__uiRegression.lastDate=row.children[3].textContent;
  });
  let changes=0;
  const liveRoute=async route=>{
    const response=await route.fetch(),json=await response.json();
    if(json.domains.length)json.domains[0].last_seen+=60+(++changes);
    await route.fulfill({response,json});
  };
  await page.route('**/api/domains?**',liveRoute);
  await page.waitForFunction(()=>document.querySelector('.connection-row').children[3].textContent!==window.__uiRegression.lastDate);
  const focus=await page.evaluate(()=>({
    retained:window.__uiRegression.focusButton===document.querySelector('.connection-row button'),
    focused:document.activeElement===window.__uiRegression.focusButton,
  }));
  assert(focus.retained && focus.focused,'La actualización del historial pierde el botón o su foco');
  await page.unroute('**/api/domains?**',liveRoute);

  // Una respuesta antigua no puede aparecer al salir y volver a la vista.
  let release,held=false,started;
  const startedPromise=new Promise(resolve=>{started=resolve;});
  const slowRoute=async route=>{
    if(new URL(route.request().url()).searchParams.get('domain')==='servicio-02' && !held){
      held=true;
      const response=await page.request.get(route.request().url()),json=await response.json();
      started();await new Promise(resolve=>{release=resolve;});
      json.domains[0].domain='stale-response.example';
      await route.fulfill({status:200,contentType:'application/json',body:JSON.stringify(json)}).catch(()=>{});
    }else await route.continue();
  };
  await page.route('**/api/domains?**',slowRoute);
  await search.fill('servicio-02');await startedPromise;
  await inventory.click();await history.click();
  await page.getByText('servicio-02.example',{exact:true}).first().waitFor();
  release();await page.waitForTimeout(150);
  assert(await page.getByText('stale-response.example',{exact:true}).count()===0,'Se aplica una respuesta de una vista anterior');
  await page.unroute('**/api/domains?**',slowRoute);
  await search.fill('');await page.locator('.connection-row').nth(199).waitFor();

  // Cincuenta cambios reales, dejando pintar cada vista. Se conserva scroll y
  // tamaño acotado de los canvas, y solo una vista puede estar activa.
  const navigation=await page.evaluate(async()=>{
    const frame=()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)));
    const tab=name=>document.querySelector(`.view-tabs [data-view="${name}"]`);
    window.scrollTo(0,1100);await frame();const expected=window.scrollY;
    for(let i=0;i<25;i++){
      tab('inventory').click();await frame();
      if(document.querySelector('#inventory-view').hidden || !document.querySelector('#connections-view').hidden)throw new Error('Visibilidad incorrecta de inventario');
      if(window.scrollY!==0)throw new Error('Inventario hereda scroll del historial');
      for(const c of document.querySelectorAll('canvas'))if(c.width>4096 || c.height>4096)throw new Error('Canvas Retina sin límites');
      tab('connections').click();await frame();
      if(document.querySelector('#connections-view').hidden || !document.querySelector('#inventory-view').hidden)throw new Error('Visibilidad incorrecta de historial');
      if(Math.abs(window.scrollY-expected)>1)throw new Error('Historial pierde su scroll');
    }
    return {switches:50,scroll:window.scrollY,expected};
  });

  const privateRow=page.locator('.connection-row').filter({has:page.getByText('dispositivo.example',{exact:true})});
  await privateRow.getByText('Dispositivo 22:2d:5c',{exact:true}).waitFor();
  await privateRow.getByRole('button',{name:'Ver en inventario',exact:true}).click();
  assert(await page.locator('#device-list [data-mac]').count()===1,'El enlace no filtra la MAC exacta');
  assert(await page.locator(`[data-mac="${privateMac}"] .dev-name`).textContent()==='Dispositivo 22:2d:5c','Nombre distinto entre vistas');
  await history.click();

  // Pestaña de navegador oculta: mantener el último snapshot sin modificar DOM.
  await page.evaluate(()=>{
    window.__uiRegression.hiddenMutations=0;
    window.__uiRegression.hiddenObserver=new MutationObserver(records=>window.__uiRegression.hiddenMutations+=records.length);
    window.__uiRegression.hiddenObserver.observe(document.body,{attributes:true,childList:true,characterData:true,subtree:true});
    Object.defineProperty(document,'hidden',{get:()=>true,configurable:true});document.dispatchEvent(new Event('visibilitychange'));
  });
  await page.waitForTimeout(1200);
  const hiddenTab=await page.evaluate(()=>{
    const mutations=window.__uiRegression.hiddenMutations;
    window.__uiRegression.hiddenObserver.disconnect();delete document.hidden;
    document.dispatchEvent(new Event('visibilitychange'));return mutations;
  });
  assert(hiddenTab===0,'Se trabaja sobre el DOM de una pestaña oculta');

  const timing=await page.evaluate(()=>new Promise(resolve=>{
    const gaps=[];let before=performance.now();
    function frame(now){gaps.push(now-before);before=now;if(gaps.length<90)requestAnimationFrame(frame);else{
      const sorted=gaps.slice(2).sort((a,b)=>a-b);resolve({samples:sorted.length,p95FrameGapMs:sorted[Math.floor(sorted.length*.95)],maxFrameGapMs:sorted.at(-1)});
    }}requestAnimationFrame(frame);
  }));
  await page.setViewportSize({width:390,height:844});
  const mobile=await page.evaluate(()=>({overflow:document.documentElement.scrollWidth>innerWidth,rows:document.querySelectorAll('.connection-row').length}));
  assert(!mobile.overflow,'Desbordamiento horizontal en móvil');
  assert(errors.length===0,errors.join('\n'));
  return {passed:true,retinaDpr:2,devices:207,historyRows:200,hiddenCanvasStable:true,hiddenInventoryMutations:hidden.mutations,
    retainedFocus:focus,staleResponsesRejected:true,navigation,hiddenTabMutations:hiddenTab,mobile,timing,pageErrors:errors};
}
