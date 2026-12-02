const API='https://gentle-dew-25ccipscope.huangweikang321.workers.dev/';
function normA(j){
  if(j.is_vpn===undefined){
    const m=String(j.asn||'').match(/^(AS\d+)\s*(.*)$/);
    return {src:'ipapi.is',full:false,ip:j.ip,cc:'',country:j.country,region:j.region,city:j.city,lat:j.lat,lon:j.lon,tz:j.timezone,
      asn:m?m[1]:'',asnOrg:m?m[2]:'',asnCc:'',org:typeof j.company==='string'?j.company:'',ctype:'',net:'',vpnSvc:'',dcName:'',abuse:0,
      f:{vpn:false,proxy:false,tor:false,dc:false,abuser:false,mobile:false,crawler:false}};
  }
  const l=j.location||{},a=j.asn||{},c=j.company||{},v=j.vpn||{},dc=j.datacenter||{};
  return {src:'ipapi.is',full:true,ip:j.ip,bogon:!!j.is_bogon,cc:(l.country_code||'').toUpperCase(),country:l.country,region:l.state,city:l.city,
    lat:l.latitude,lon:l.longitude,tz:l.timezone,asn:a.asn,asnOrg:a.org||a.descr,asnCc:(a.country||'').toUpperCase(),org:c.name,ctype:c.type||a.type,
    net:c.network||a.route,vpnSvc:v.service||'',dcName:dc.datacenter||'',abuse:parseFloat(c.abuser_score)||0,
    f:{vpn:!!j.is_vpn,proxy:!!j.is_proxy,tor:!!j.is_tor,dc:!!j.is_datacenter,abuser:!!j.is_abuser,mobile:!!j.is_mobile,crawler:!!j.is_crawler}};
}
function normW(j){
  const c=j.connection||{},s=j.security;
  return {src:'ipwho.is',full:!!s,ip:j.ip,cc:(j.country_code||'').toUpperCase(),country:j.country,region:j.region,city:j.city,lat:j.latitude,lon:j.longitude,
    tz:(j.timezone||{}).id,asn:c.asn?'AS'+c.asn:'',asnOrg:c.org,asnCc:'',org:c.isp,ctype:'',net:'',vpnSvc:'',dcName:'',abuse:0,
    f:{vpn:!!(s&&s.vpn),proxy:!!(s&&s.proxy),tor:!!(s&&s.tor),dc:!!(s&&s.hosting),abuser:false,mobile:!!(s&&s.mobile),crawler:false}};
}
const BAD=new Set(['CN','HK','MO','RU','BY','IR','KP','SY','CU','VE']);
const HOST=/amazon|aws|google|microsoft|azure|digitalocean|ovh|hetzner|linode|akamai|vultr|choopa|oracle|alibaba|aliyun|tencent|cloudflare|leaseweb|contabo|m247|datacamp|hosting|datacenter|data center|cloud|server|vps|colo/i;
const ISPW=/telecom|telekom|broadband|cable|comcast|verizon|at&t|spectrum|charter|mobile|wireless|unicom|cellular|communications|internet service|fiber|telefonica|vodafone|orange|ntt|kddi|softbank/i;
function normP(j,ip){
  const r=j&&j[ip];if(!r||typeof r!=='object')return null;
  const t=String(r.type||'').toLowerCase(),px=r.proxy==='yes';
  return {ip:ip,cc:(r.isocode||'').toUpperCase(),country:r.country,region:r.region,city:r.city,lat:r.latitude,lon:r.longitude,tz:r.timezone,
        asn:r.asn,asnOrg:r.provider,org:r.provider||r.organisation,risk:+r.risk||0,ptype:t,
    f:{vpn:px&&/vpn/.test(t),proxy:px&&!/vpn|tor/.test(t),tor:/tor/.test(t),dc:/hosting/.test(t),mobile:/wireless/.test(t)}};
}
function normG(j){
  const n=j&&j.network,a=n&&n.autonomous_system;if(!a)return null;
  return {asn:a.asn?'AS'+a.asn:'',asnOrg:a.organization||a.name,asnCc:/^[A-Za-z]{2}$/.test(String(a.country||''))?a.country.toUpperCase():'',net:n.cidr||'',f:{}};
}
const okr=r=>r.status==='fulfilled'&&r.value;
async function lookup(ip){
  const names=['ipapi.is','proxycheck.io','ipwho.is','ip.guide'];
  let rs=null;
  if(API){
    try{
      const self=!ip;
      const j=await fj(API+'?ip='+encodeURIComponent(ip||'')+(self?'&t='+Date.now():''),self?{cache:'no-store'}:{},12000);
      if(j&&j.ip){ip=j.ip;rs=[j.a,j.p,j.w,j.g].map(v=>v?{status:'fulfilled',value:v}:{status:'rejected',reason:new Error('中转站未取得数据')})}
    }catch(e){}
  }
  if(!rs){
    if(!ip){
      try{ip=(await fj('https://api.ipify.org?format=json',{cache:'no-store'},5000)).ip}
      catch(e){try{ip=(await fj('https://ipwho.is/',{cache:'no-store'},5000)).ip}catch(e2){}}
    }
    const q=ip?encodeURIComponent(ip):'';
    rs=await Promise.allSettled([
      fj('https://api.ipapi.is/'+(q?'?q='+q:'')),
      ip?fj('https://proxycheck.io/v2/'+q+'?vpn=1&asn=1&risk=1'):Promise.reject(new Error('no ip')),
      fj('https://ipwho.is/'+q),
      fj('https://ip.guide/'+q)]);
  }
  const A=okr(rs[0])&&rs[0].value.ip&&!rs[0].value.error?normA(rs[0].value):null;
  const P=okr(rs[1])?normP(rs[1].value,ip):null;
  const W=okr(rs[2])&&rs[2].value.success!==false&&rs[2].value.ip?normW(rs[2].value):null;
  const G=okr(rs[3])?normG(rs[3].value):null;
  const got=[A,P,W,G],base=(A&&A.full&&A)||(P&&W&&W)||A||W||P;
  if(!base)throw new Error('三个数据源都查询失败，可能触发了频率限制或被网络拦截，请稍后重试');
  const d=Object.assign({ip:ip,asnCc:'',ctype:'',net:'',vpnSvc:'',dcName:'',abuse:0},base);
  d.f=Object.assign({vpn:false,proxy:false,tor:false,dc:false,abuser:false,mobile:false,crawler:false},base.f);
  d.full=!!((A&&A.full)||P||(W&&W.full));
  [P,W,G].forEach(x=>{if(x&&x!==base)['cc','country','region','city','lat','lon','tz','asn','asnOrg','org','asnCc','net'].forEach(k=>{if(d[k]==null||d[k]==='')d[k]=x[k]})});
  [P,W,G].forEach(x=>{if(x&&x!==base)for(const k in x.f)d.f[k]=d.f[k]||x.f[k]});
  if(P){d.pr=P.risk;d.ptype=P.ptype}
  const nm=(d.org||'')+' '+(d.asnOrg||''),pt=d.ptype||'';
  if(!d.ctype){
    if(/residential/.test(pt))d.ctype='isp';
    else if(/business/.test(pt))d.ctype='business';
    else if(d.f.dc||HOST.test(nm)){d.ctype='hosting';d.f.dc=true;d.guess=true}
    else if(ISPW.test(nm)){d.ctype='isp';d.guess=true}
  }
  const why=r=>{const m=String((r.reason&&r.reason.message)||(r.value&&(r.value.error||r.value.message))||'无效数据');return /abort/i.test(m)?'超时':/fetch|network|load failed/i.test(m)?'被拦截或跨域':m};
  const bad=names.map((n,i)=>got[i]?'':n+'（失败：'+why(rs[i])+'）').filter(Boolean);
  d.srcs=names.filter((n,i)=>got[i]).join(' + ')+(d.full||!bad.length?'':'　'+bad.join('　'));
  const ccs=got.filter(x=>x&&x.cc).map(x=>x.cc);
  d.check=ccs.length>1?(new Set(ccs).size===1?'各数据源国家一致':'国家不一致：'+got.map((x,i)=>x&&x.cc?names[i]+'='+x.cc:'').filter(Boolean).join('，')):'';
  d.at=new Date().toLocaleTimeString('zh-CN',{hour12:false});
  return d;
}