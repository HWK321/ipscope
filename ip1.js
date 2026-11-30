const $=s=>document.querySelector(s);
const esc=s=>String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const isV4=s=>/^(\d{1,3}\.){3}\d{1,3}$/.test(s)&&s.split('.').every(n=>+n<256);
const isV6=s=>s.includes(':')&&/^[0-9a-f:.]+$/i.test(s);
function parse(t){
  const seen=new Set();
  return t.split(/[\s,;，；]+/).map(x=>{
    let h=x.trim().replace(/^[a-z][a-z0-9+.-]*:\/\//i,'').split(/[\/?#]/)[0].replace(/^.*@/,'');
    if(h.startsWith('[')){h=h.slice(1,h.indexOf(']'))}
    else if(/^[^:]+:\d+$/.test(h)){h=h.split(':')[0]}
    return h.toLowerCase().replace(/\.$/,'');
  }).filter(h=>h&&!seen.has(h)&&seen.add(h)).slice(0,6);
}
async function fj(u,o,ms){
  const c=new AbortController(),t=setTimeout(()=>c.abort(),ms||9000);
  try{const r=await fetch(u,Object.assign({},o,{signal:c.signal}));if(!r.ok)throw new Error('HTTP '+r.status);return await r.json()}
  finally{clearTimeout(t)}
}
async function doh(name,type){
  const q=encodeURIComponent(name);
  for(const u of ['https://cloudflare-dns.com/dns-query?name='+q+'&type='+type,'https://dns.google/resolve?name='+q+'&type='+type]){
    try{const j=await fj(u,{headers:{accept:'application/dns-json'}},6000);return j.Answer||[]}catch(e){}
  }
  throw new Error('DNS 解析服务不可用');
}
async function resolve(host){
  const [a,b]=await Promise.all([doh(host,'A'),doh(host,'AAAA')]);
  const all=a.concat(b);
  const v4=[...new Set(all.filter(r=>r.type===1).map(r=>r.data))],v6=[...new Set(all.filter(r=>r.type===28).map(r=>r.data))];
  const cname=[...new Set(all.filter(r=>r.type===5).map(r=>r.data.replace(/\.$/,'')))];
  if(!v4.length&&!v6.length)throw new Error('该域名没有 A / AAAA 解析记录');
  return {ips:v4.concat(v6).slice(0,8),cname};
}
const cn=cc=>{try{return new Intl.DisplayNames(['zh-CN'],{type:'region'}).of(cc)}catch(e){return cc}};
