const crypto=require('crypto');
const ADMINS=['helomiha2@gmail.com','rssharifu@gmail.com'];
const REPO='rssharifu-cmd/Honey-Engineering-Workshop-';
function sign(email){const exp=Date.now()+7*24*3600*1000;const data=email+'.'+exp;const sig=crypto.createHmac('sha256',process.env.ADMIN_SECRET||'').update(data).digest('hex');return data+'.'+sig;}
function verify(tok){try{const p=tok.split('.');const email=p.slice(0,-2).join('.');const exp=+p[p.length-2];const sig=p[p.length-1];if(!ADMINS.includes(email)||Date.now()>exp)return null;const good=crypto.createHmac('sha256',process.env.ADMIN_SECRET||'').update(email+'.'+exp).digest('hex');return crypto.timingSafeEqual(Buffer.from(sig),Buffer.from(good))?email:null;}catch(e){return null;}}
async function gh(path,method,body){const r=await fetch('https://api.github.com/repos/'+REPO+'/contents/'+path,{method,headers:{Authorization:'Bearer '+process.env.GITHUB_TOKEN,Accept:'application/vnd.github+json','Content-Type':'application/json'},body:body?JSON.stringify(body):undefined});const j=await r.json().catch(()=>({}));if(!r.ok)throw new Error(j.message||r.status);return j;}
module.exports=async(req,res)=>{
 if(req.method!=='POST')return res.status(405).json({error:'POST only'});
 const b=req.body||{};
 try{
  if(b.action==='login'){
    const email=String(b.email||'').trim().toLowerCase();
    if(!ADMINS.includes(email))return res.status(403).json({error:'Ei email admin na'});
    if(!process.env.ADMIN_PIN||String(b.pin)!==process.env.ADMIN_PIN)return res.status(403).json({error:'PIN bhul'});
    return res.json({token:sign(email),email});
  }
  const email=verify(b.token||'');
  if(!email)return res.status(401).json({error:'Login lagbe'});
  if(b.action==='upload'){
    const kind=b.kind==='design'?'designs':'uploads';
    const name=Date.now()+'-'+String(b.filename||'photo.jpg').replace(/[^a-zA-Z0-9._-]/g,'_');
    const path='images/'+kind+'/'+name;
    await gh(path,'PUT',{message:'Admin upload '+name,content:b.content});
    // update json list
    let list=[],sha;
    try{const cur=await gh(kind+'.json','GET');sha=cur.sha;list=JSON.parse(Buffer.from(cur.content,'base64').toString());}catch(e){}
    list.unshift({src:path,title:String(b.title||'').slice(0,120),date:new Date().toISOString()});
    await gh(kind+'.json','PUT',{message:'Admin update '+kind,content:Buffer.from(JSON.stringify(list,null,1)).toString('base64'),sha});
    return res.json({ok:true,path});
  }
  return res.status(400).json({error:'Unknown action'});
 }catch(e){return res.status(500).json({error:String(e.message||e)});}
};
