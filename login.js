(()=>{
 'use strict';
 const form=document.getElementById('login-form'),input=document.getElementById('password'),submit=document.getElementById('submit'),message=document.getElementById('message'),toggle=document.getElementById('toggle-password');
 const decode=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
 let sending=false,frame=null,timer=null,expires=0;
 function lock(reason=''){clearTimeout(timer);timer=null;expires=0;if(frame){frame.remove();frame=null;}document.body.classList.remove('app-open');input.value='';message.textContent=reason;input.focus()}
 window.addEventListener('message',e=>{if(frame&&e.source===frame.contentWindow&&e.origin===location.origin&&e.data?.type==='opc-lock')lock('已退出，请重新输入访问密码。')});
 document.addEventListener('visibilitychange',()=>{if(expires&&Date.now()>=expires)lock('访问已到期，请重新输入密码。')});
 toggle.addEventListener('click',()=>{const show=input.type==='password';input.type=show?'text':'password';toggle.textContent=show?'隐藏':'显示';toggle.setAttribute('aria-label',show?'隐藏密码':'显示密码');toggle.setAttribute('aria-pressed',String(show))});
 input.addEventListener('input',()=>{message.textContent='';input.removeAttribute('aria-invalid')});
 form.addEventListener('submit',async e=>{
  e.preventDefault();if(sending||!input.value)return;
  sending=true;submit.disabled=true;submit.textContent='正在验证…';message.textContent='';let stage='download';
  try{
   if(!window.isSecureContext||!crypto.subtle||!window.DecompressionStream)throw Error('browser');
   const response=await fetch(new URL('./payload.json',location.href),{cache:'no-store'});if(!response.ok)throw Error('download');
   const packet=await response.json();if(packet.version!==1||packet.algorithm!=='AES-256-GCM'||packet.kdf!=='PBKDF2-SHA256'||packet.iterations!==600000)throw Error('format');
   const passwordBytes=new TextEncoder().encode(input.value),material=await crypto.subtle.importKey('raw',passwordBytes,'PBKDF2',false,['deriveKey']);passwordBytes.fill(0);
   const key=await crypto.subtle.deriveKey({name:'PBKDF2',salt:decode(packet.salt),iterations:packet.iterations,hash:'SHA-256'},material,{name:'AES-GCM',length:256},false,['decrypt']);stage='decrypt';
   const compressed=await crypto.subtle.decrypt({name:'AES-GCM',iv:decode(packet.iv),additionalData:new TextEncoder().encode('JIAYU-OPC-MAP:1'),tagLength:128},key,decode(packet.data));stage='open';
   const payload=JSON.parse(await new Response(new Blob([compressed]).stream().pipeThrough(new DecompressionStream('gzip'))).text());
   if(typeof payload.html!=='string'||!payload.html.startsWith('<!doctype html>'))throw Error('format');
   frame=document.createElement('iframe');frame.id='demo-frame';frame.title='家裕 OPC 点位与组态画面对照';frame.srcdoc=payload.html;
   input.value='';input.type='password';toggle.textContent='显示';toggle.setAttribute('aria-label','显示密码');toggle.setAttribute('aria-pressed','false');
   document.body.append(frame);document.body.classList.add('app-open');expires=Date.now()+8*60*60*1000;timer=setTimeout(()=>lock('访问已到期，请重新输入密码。'),8*60*60*1000);
  }catch(error){if(frame)lock();message.textContent=stage==='decrypt'?'访问密码不正确，请重新输入。':error.message==='browser'?'请使用新版 Chrome、Edge 或 Safari。':stage==='open'?'对照页面加载失败，请刷新后重试。':'下载失败，请检查网络后重试。';input.setAttribute('aria-invalid','true');input.focus()}
  finally{sending=false;submit.disabled=false;submit.textContent='验证并打开'}
 });
})();
