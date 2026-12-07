'use strict';
const qs = (selector, root=document) => root.querySelector(selector);
const csrf = qs('meta[name=csrf]').content;

async function post(path, data={}) {
  const response = await fetch(path, {
    method:'POST', headers:{'Content-Type':'application/json','X-Postadesk':csrf}, body:JSON.stringify(data)
  });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error || 'Операция не выполнена.');
  return result;
}
function feedback(form, text, failed=false) {
  const el=qs('.feedback',form);
  el.textContent=text;
  el.classList.toggle('error',failed);
}
let toastTimer;
function notify(text) {
  const el=qs('#toast');
  el.textContent=text;
  el.hidden=false;
  clearTimeout(toastTimer);
  toastTimer=setTimeout(()=>el.hidden=true,4500);
}
function report(error) {
  return error instanceof TypeError ? 'Связь с локальным сайтом прервалась. Проверьте запуск приложения.' : error.message;
}
for (const form of document.querySelectorAll('form[data-endpoint]')) {
  const creating = form.dataset.endpoint==='/api/jobs';
  if(creating){
    form.elements.token.value=sessionStorage.getItem('posta-create') || form.elements.token.value;
    sessionStorage.setItem('posta-create',form.elements.token.value);
  }
  form.addEventListener('submit',async e=>{
    e.preventDefault();
    const button=qs('button',form);
    if(button.disabled)return;
    button.disabled=true;
    try {
      const result=await post(form.dataset.endpoint,Object.fromEntries(new FormData(form)));
      if(result.location){
        if(creating)sessionStorage.removeItem('posta-create');
        location.assign(result.location);return;
      }
      if(form.dataset.endpoint==='/api/key'){
        form.reset();qs('#key-state').textContent='Ключ сохранён';qs('#key-state').classList.add('done');
      }
      if(form.id==='rename' || form.id==='reassign'){location.reload();return;}
      feedback(form,result.message);
    } catch(err){feedback(form,report(err),true);}
    finally{button.disabled=false;}
  });
}
for(const button of document.querySelectorAll('[data-action]')){
  button.addEventListener('click',async()=>{
    button.disabled=true;
    try{const r=await post(button.dataset.action);notify(r.message);}
    catch(err){notify(report(err));}
    finally{button.disabled=false;}
  });
}
const importer=qs('#import-form');
if(importer){
  let token=null;
  importer.addEventListener('change',()=>{token=null;qs('#preview').hidden=true;});
  importer.addEventListener('submit',async e=>{
    e.preventDefault();
    const button=qs('button',importer);
    button.disabled=true;token=null;qs('#preview').hidden=true;
    try{
      const file=qs('#order').files[0];
      if(!file || file.size>524288)throw new Error('Выберите файл размером до 512 КБ.');
      const bytes=await file.arrayBuffer();
      let text;
      if(new Uint8Array(bytes)[0]===255 && new Uint8Array(bytes)[1]===254)text=new TextDecoder('utf-16le').decode(bytes);
      else {
        try{text=new TextDecoder('utf-8',{fatal:true}).decode(bytes);}
        catch{text=new TextDecoder('windows-1251').decode(bytes);}
      }
      const result=await post('/api/preview',{text,sep:qs('#sep').value,email_col:qs('#email-col').value,pass_col:qs('#pass-col').value,header:qs('#header-row').checked});
      token=result.preview;
      qs('#preview-count').textContent='Распознано: '+result.rows.length+' · К импорту: '+result.count+' · Дубликатов: '+result.duplicates;
      qs('#preview-errors').textContent=result.invalid.length?'Требуют исправления строки: '+result.invalid.join(', '):'Все строки распознаны.';
      const table=qs('#preview-rows'); table.replaceChildren();
      for(const row of result.rows){
        const tr=table.insertRow();
        for(const v of [row.line,row.email,'••••••••',row.duplicate?'Дубликат':'К импорту'])tr.insertCell().textContent=v;
      }
      qs('#preview').hidden=false;qs('#commit-import').disabled=!result.count;feedback(importer,'');
    }catch(err){feedback(importer,report(err),true);}
    finally{button.disabled=false;}
  });
  qs('#commit-import').addEventListener('click',async e=>{
    const button=e.currentTarget;
    if(!token || button.disabled)return;
    button.disabled=true;
    try{
      const r=await post('/api/import',{preview:token});sessionStorage.setItem('posta-flash',r.message);location.reload();
    }catch(err){feedback(importer,report(err),true);button.disabled=false;}
  });
}
const flash=sessionStorage.getItem('posta-flash');
if(flash){notify(flash);sessionStorage.removeItem('posta-flash');}
const job=qs('#job');
if(job){
  const prefix='/api/jobs/'+job.dataset.id;
  const exporter=qs('#keepass');
  if(exporter){
    exporter.addEventListener('submit',async event=>{
      event.preventDefault();
      const button=qs('button',exporter);
      if(button.disabled)return;
      button.disabled=true;
      try{
        const request=fetch(prefix+'/keepass',{
          method:'POST',cache:'no-store',
          headers:{'Content-Type':'application/json','X-Postadesk':csrf},
          body:JSON.stringify({master:exporter.elements.master.value})
        });
        exporter.reset();
        const response=await request;
        if(!response.ok)throw new Error((await response.json()).error || 'Экспорт не выполнен.');
        const url=URL.createObjectURL(await response.blob());
        const download=document.createElement('a');
        download.href=url;
        download.download=exporter.dataset.file;
        document.body.append(download);
        download.click();
        download.remove();
        setTimeout(()=>URL.revokeObjectURL(url),2000);
        feedback(exporter,'Зашифрованный файл передан браузеру.');
      }catch(err){feedback(exporter,report(err),true);}
      finally{button.disabled=false;}
    });
  }
  if(new URLSearchParams(location.search).has('resume')){
    history.replaceState(null,'',location.pathname);
    post(prefix+'/focus').catch(e=>notify(report(e)));
  }
  async function poll(){
    try{
      const r=await fetch(prefix);
      if(!r.ok)throw new Error();
      const state=await r.json();
      if(state.phase!==job.dataset.phase || (state.needed_field || '')!==job.dataset.needed || String(state.name_blocked)!==job.dataset.blocked ||
         (state.actual_outlook && state.pwd_state!==job.dataset.password)){location.reload();return;}
      qs('#job-note').textContent=state.note;
      qs('#masked').hidden=state.note!==job.dataset.masked;
    }catch{qs('#job-note').textContent='Нет связи с приложением. После перезапуска обновите страницу.';}
    setTimeout(poll,1000);
  }
  setTimeout(poll,650);
}

