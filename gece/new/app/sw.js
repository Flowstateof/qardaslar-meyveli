// qabıq keşi: şəkillər və şriftlər keşdən (sürətli), səhifə serverdən; məlumat həmişə serverdən
const C="qm-v5",F=["/","/index.html","/manifest.json","/img/icon-192.png","/img/icon-512.png","/img/card_back.jpg","/img/bg_bugun_blur.jpg","/img/bg_nisye_blur.jpg","/img/bg_kassa_blur.jpg","/img/bg_hesabat_blur.jpg"];
self.addEventListener("install",e=>{e.waitUntil(caches.open(C).then(c=>c.addAll(F.map(u=>new Request(u,{cache:"reload"})))));self.skipWaiting()});
self.addEventListener("activate",e=>{e.waitUntil(caches.keys().then(k=>Promise.all(k.filter(x=>x!==C).map(x=>caches.delete(x)))));self.clients.claim()});
const net=r=>fetch(r).then(x=>{if(x.ok){const cp=x.clone();caches.open(C).then(c=>c.put(r,cp))}return x});
self.addEventListener("fetch",e=>{const u=new URL(e.request.url);if(e.request.method!=="GET"||u.origin!==location.origin||u.pathname.startsWith("/api")||u.pathname.startsWith("/b/"))return;
 e.respondWith(u.pathname.startsWith("/img/")?caches.match(e.request).then(m=>m||net(e.request)):Promise.race([net(e.request),new Promise((_,no)=>setTimeout(no,4000))]).catch(()=>caches.match(e.request,{ignoreSearch:true}).then(m=>m||fetch(e.request))))});
