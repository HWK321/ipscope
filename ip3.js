function card(d,dom){
  const s=score(d),f=d.f,lv=s<20?['低','var(--ok)']:s<50?['中','var(--warn)']:['高','var(--bad)'];
  const sh=share(d);const native=d.cc&&d.asnCc?(d.cc===d.asnCc?'原生 IP':'广播 IP'):'';
  const B=(t,c)=>'<span class="b '+(c||'')+'">'+esc(t)+'</span>';
  let bd=[];
  if(d.full){bd.push(f.vpn?B('VPN'+(d.vpnSvc?' · '+d.vpnSvc:''),'bad'):B('未检出 VPN','ok'));bd.push(f.proxy?B('代理 Proxy','bad'):B('未检出代理','ok'))}
  else bd.push(B('无 VPN / 代理数据'));
  if(f.tor)bd.push(B('Tor 出口','bad'));
  if(f.dc&&d.dcName)bd.push(B('数据中心 · '+d.dcName,'warn'));
  if(f.abuser)bd.push(B('滥用记录','bad'));
  if(f.crawler)bd.push(B('爬虫','warn'));
  if(native)bd.push(B(native,native==='原生 IP'?'ok':'warn'));
  bd.push(B(typeOf(d)));
  let v;
  if(!d.full)v='备用数据源仅提供归属地，无法判断 VPN / 代理。';
  else if(f.vpn||f.proxy||f.tor)v='该 IP 被识别为 '+[f.vpn&&'VPN'+(d.vpnSvc?'（'+d.vpnSvc+'）':''),f.proxy&&'代理',f.tor&&'Tor 出口'].filter(Boolean).join(' / ')+'，所属网络：'+(d.org||d.asnOrg||'未知')+'。';
  else if(f.dc)v='未被标记为 VPN，但属于机房网络（'+(d.org||d.asnOrg||'未知')+'），可能是自建代理或云服务器出口。';
  else v='未发现 VPN / 代理特征，类型：'+typeOf(d)+'。';
  if(dom)v+=' 提示：这是域名解析出的网站服务器 IP，VPN / 共享度判断主要针对用户上网出口，对服务器仅供参考。';
  const loc=[(d.cc&&cn(d.cc))||d.country,d.region,d.city].filter(Boolean).join(' · ');
  const K=(k,x)=>x?'<div><small>'+k+'</small><b>'+esc(x)+'</b></div>':'';
  const map=(d.lat!=null&&d.lon!=null)?'<iframe loading="lazy" title="地图" src="https://www.openstreetmap.org/export/embed.html?bbox='+(d.lon-.2)+','+(d.lat-.12)+','+(+d.lon+.2)+','+(+d.lat+.12)+'&amp;marker='+d.lat+','+d.lon+'"></iframe>':'';
  return '<div class="card"><div class="top">'+
    (d.cc?'<img class="flag" alt="" src="https://flagcdn.com/w80/'+d.cc.toLowerCase()+'.png" onerror="this.style.visibility=\'hidden\'">':'')+
    '<div><div class="ip">'+esc(d.ip)+'</div><div class="loc">'+esc(loc||'位置未知')+(d.cc?' ('+esc(d.cc)+')':'')+'</div></div><span class="sp"></span>'+
    '<button data-copy="'+esc(d.ip)+'">复制 IP</button></div>'+
    '<div class="badges">'+bd.join('')+'</div>'+
    '<div class="risk"><span>风控值'+(d.full?'':'（推测）')+'</span><div class="bar"><i style="width:'+s+'%;background:'+lv[1]+'"></i></div><b style="color:'+lv[1]+'">'+s+' · '+lv[0]+'</b></div>'+
    '<div class="grid">'+K('ASN',d.asn)+K('ASN 所有者',d.asnOrg)+K('企业',d.org)+K('网段',d.net)+K('IP 类型',typeOf(d)+(native?' · '+native:''))+K('时区',d.tz?d.tz+(localTime(d.tz)?'（当地 '+localTime(d.tz)+'）':''):'')+
      K('坐标',d.lat!=null?d.lat+', '+d.lon:'')+K('数据源',d.srcs)+K('多源校验',d.check)+K('查询时间',d.at)+'</div>'+
    '<div class="sec"><h4>大模型检测（参考）</h4><div class="grid">'+ai(d).map(x=>'<div><small>'+x[0]+'</small><b class="t-'+x[2]+'">'+esc(x[1])+'</b></div>').join('')+'</div></div>'+
    '<div class="sec"><h4>共享度估计</h4><div class="grid"><div><small>共享程度</small><b class="t-'+sh[2]+'">'+esc(sh[0])+'</b></div><div><small>依据</small><b>'+esc(sh[1])+'</b></div></div></div>'+
    '<div class="sec"><h4>适用场景</h4><div class="grid">'+scenes(d).map(x=>'<div><small>'+esc(x[0])+'</small><b class="t-'+(x[1]==='✓'?'ok':x[1]==='✗'?'bad':'warn')+'">'+x[1]+' '+esc(x[2])+'</b></div>').join('')+'</div></div>'+
    '<div class="verdict">'+esc(v)+'</div>'+map+'</div>';
}
let busy=0,lastSelf=false;
async function run(targets,self){
  const my=++busy,out=$('#out');
  lastSelf=!!self;
  out.innerHTML='<div class="card load">查询中…</div>';
  const parts=[];
  const show=()=>{if(my===busy)out.innerHTML=parts.join('')};
  const jobs=(self?[null]:targets).map(async(t,i)=>{
    try{
      if(t===null){parts[i]=card(await lookup(''));return}
      if(isV4(t)||isV6(t)){parts[i]=card(await lookup(t));return}
      if(!/^[a-z0-9\u00a1-\uffff]([a-z0-9\u00a1-\uffff.-]*)\.[a-z0-9\u00a1-\uffff-]{2,}$/i.test(t))throw new Error('不是有效的 IP 或域名');
      const r=await resolve(t);
      const res=await Promise.all(r.ips.map(ip=>lookup(ip).then(x=>card(x,true),e=>'<div class="card err">'+esc(ip)+'：'+esc(e.message)+'</div>')));
      parts[i]='<div class="card dom">'+esc(t)+' <small>→ '+r.ips.length+' 个解析地址'+(r.cname.length?'，CNAME：'+esc(r.cname.join(' → ')):'')+'</small></div>'+res.join('');
    }catch(e){parts[i]='<div class="card err">'+esc(t||'我的 IP')+'：'+esc(e.message||e)+'</div>'}
    show();
  });
  await Promise.all(jobs);show();
  if(!self)saveHist(targets);
}
function getHist(){try{return JSON.parse(localStorage.getItem('ipscope_h')||'[]')}catch(e){return[]}}
function saveHist(t){try{localStorage.setItem('ipscope_h',JSON.stringify([...new Set(t.concat(getHist()))].slice(0,8)))}catch(e){}drawHist()}
function drawHist(){const h=getHist();$('#hist').innerHTML=h.map(x=>'<button data-q="'+esc(x)+'">'+esc(x)+'</button>').join('')}
function go(){const t=parse($('#q').value);if(t.length){history.replaceState(null,'','#'+encodeURIComponent(t.join(' ')));run(t)}}
$('#go').addEventListener('click',go);
$('#q').addEventListener('keydown',e=>{if(e.key==='Enter')go()});
$('#me').addEventListener('click',()=>{$('#q').value='';run([],true)});
document.addEventListener('click',e=>{
  const c=e.target.closest&&e.target.closest('[data-copy]'),h=e.target.closest&&e.target.closest('[data-q]');
  if(c){try{navigator.clipboard.writeText(c.dataset.copy);c.textContent='已复制'}catch(x){}}
  if(h){$('#q').value=h.dataset.q;go()}
});
document.addEventListener('visibilitychange',()=>{if(document.visibilityState==='visible'&&lastSelf)run([],true)});
drawHist();
const init=decodeURIComponent((location.hash||'').slice(1));
if(init){$('#q').value=init;go()}else run([],true);