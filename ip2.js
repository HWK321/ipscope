function normA(j){
  const l=j.location||{},a=j.asn||{},c=j.company||{},v=j.vpn||{},dc=j.datacenter||{};
  return {src:'ipapi.is',full:true,ip:j.ip,bogon:!!j.is_bogon,cc:(l.country_code||'').toUpperCase(),country:l.country,region:l.state,city:l.city,
    lat:l.latitude,lon:l.longitude,tz:l.timezone,asn:a.asn,asnOrg:a.org||a.descr,asnCc:(a.country||'').toUpperCase(),org:c.name,ctype:c.type||a.type,
    net:c.network||a.route,vpnSvc:v.service||'',dcName:dc.datacenter||'',abuse:parseFloat(c.abuser_score)||0,
    f:{vpn:!!j.is_vpn,proxy:!!j.is_proxy,tor:!!j.is_tor,dc:!!j.is_datacenter,abuser:!!j.is_abuser,mobile:!!j.is_mobile,crawler:!!j.is_crawler}};
}
function normW(j){
  const c=j.connection||{};
  return {src:'ipwho.is（无 VPN 数据）',full:false,ip:j.ip,cc:(j.country_code||'').toUpperCase(),country:j.country,region:j.region,city:j.city,lat:j.latitude,lon:j.longitude,
    tz:(j.timezone||{}).id,asn:c.asn?'AS'+c.asn:'',asnOrg:c.org,asnCc:'',org:c.isp,ctype:'',net:'',vpnSvc:'',dcName:'',abuse:0,
    f:{vpn:false,proxy:false,tor:false,dc:false,abuser:false,mobile:false,crawler:false}};
}
async function lookup(ip){
  const [a,w]=await Promise.allSettled([fj('https://api.ipapi.is/'+(ip?'?q='+encodeURIComponent(ip):'')),fj('https://ipwho.is/'+encodeURIComponent(ip||''))]);
  const A=a.status==='fulfilled'&&a.value&&a.value.ip&&!a.value.error?normA(a.value):null;
  const W=w.status==='fulfilled'&&w.value&&w.value.success!==false&&w.value.ip?normW(w.value):null;
  if(!A&&!W)throw new Error('IP 查询失败，请稍后重试（可能触发了接口频率限制）');
  if(!A)return W;
  if(W){A.alt=W;A.agree=!A.cc||!W.cc||A.cc===W.cc;if(A.lat==null&&W.lat!=null){A.lat=W.lat;A.lon=W.lon}}
  return A;
}
function score(d){
  const f=d.f;let s=0;
  if(f.vpn)s+=35;if(f.proxy)s+=30;if(f.tor)s+=45;if(f.dc)s+=15;if(f.abuser)s+=25;if(f.crawler)s+=8;
  return Math.min(100,Math.round(s+Math.min(20,d.abuse*100)));
}
function typeOf(d){
  if(d.bogon)return '保留 / 内网地址';
  if(d.f.mobile)return '移动网络';
  if(d.f.dc)return '机房 / 数据中心';
  return {isp:'ISP 宽带（疑似住宅）',hosting:'机房 / 托管',business:'企业网络',education:'教育网络',government:'政府网络',banking:'金融网络'}[String(d.ctype).toLowerCase()]||'未知';
}
const BAD=new Set(['CN','HK','MO','RU','BY','IR','KP','SY','CU','VE']);
function ai(d){
  return ['ChatGPT','Claude','Gemini'].map(n=>{
    const f=d.f;let t,c;
    if(!d.cc){t='位置未知';c=''}
    else if(BAD.has(d.cc)){t='该地区不在支持范围';c='bad'}
    else if(!d.full){t='地区一般受支持（无风控数据）';c='warn'}
    else if(f.vpn||f.proxy||f.tor){t='地区受支持，但 IP 被标为 VPN / 代理，易触发风控';c='warn'}
    else if(f.dc){t='地区受支持，机房 IP 有一定风控概率';c='warn'}
    else{t='地区受支持，IP 干净';c='ok'}
    return [n,t,c];
  });
}
function share(d){
  const f=d.f;
  if(f.tor)return ['极高','Tor 出口节点，被大量用户同时使用','bad'];
  if(f.vpn)return ['高','VPN 出口，通常多人共用'+(d.vpnSvc?'（'+d.vpnSvc+'）':''),'bad'];
  if(f.proxy)return ['较高','公共代理出口，可能多人共用','warn'];
  if(f.mobile)return ['较高','移动网络，运营商 CGNAT 常让多个用户共用一个 IP','warn'];
  if(f.dc)return ['中等','机房 IP：可能是独享服务器，也可能是多人共用的代理','warn'];
  if(d.ctype==='isp')return ['低','家庭宽带，通常单户使用（个别运营商会共用 IP）','ok'];
  return ['未知','缺少足够特征','']; 
}
function scenes(d){
  const f=d.f,r=score(d),isp=d.ctype==='isp'&&!f.dc,bad=f.vpn||f.proxy||f.tor,a=ai(d);
  const aiOk=a.every(x=>x[2]==='ok')?'✓':a.some(x=>x[2]==='bad')?'✗':'△';
  return [
    ['AI 大模型',aiOk,aiOk==='✓'?'地区与风控均无明显问题':aiOk==='✗'?'地区不在支持范围':'存在风控风险'],
    ['流媒体解锁',bad||f.dc?'✗':isp?'✓':'△',bad||f.dc?'机房 / VPN 段常被流媒体封禁':isp?'住宅 ISP，通过率较高':'需实测'],
    ['跨境电商 / 社媒',isp&&!bad?'✓':bad?'✗':'△',isp&&!bad?'住宅属性，关联风险较低':'平台对机房 / 代理 IP 较敏感'],
    ['注册 / 支付',r<20?'✓':r<50?'△':'✗','风控值 '+r],
    ['网页浏览 / 下载',BAD.has(d.cc)&&d.cc!=='CN'?'△':'✓','通用'],
    ['服务器 / 部署',f.dc?'✓':'△',f.dc?'机房网络，适合部署':'非机房网络']
  ];
}
function localTime(tz){try{return new Date().toLocaleString('zh-CN',{timeZone:tz,hour12:false})}catch(e){return ''}}
