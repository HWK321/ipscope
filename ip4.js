function score(d){
  const f=d.f;let s=0;
  if(f.vpn)s+=35;if(f.proxy)s+=30;if(f.tor)s+=45;if(f.dc)s+=15;if(f.abuser)s+=25;if(f.crawler)s+=8;
  return Math.min(100,Math.round(s+Math.min(20,d.abuse*100)+Math.min(20,(d.pr||0)/5)));
}
function typeOf(d){
  if(d.bogon)return '保留 / 内网地址';
  if(d.f.mobile)return '移动网络';
  if(d.f.dc)return '机房 / 数据中心';
  const g=d.guess?'（推测）':'';
  return g+{isp:'ISP 宽带（疑似住宅）',hosting:'机房 / 托管',business:'企业网络',education:'教育网络',government:'政府网络',banking:'金融网络'}[String(d.ctype).toLowerCase()]||'未知';
}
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
  if(['business','education','government'].includes(String(d.ctype).toLowerCase()))return ['中等','企业 / 机构网络：同一出口通常被多人共用，数量因规模而异','warn'];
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