const express = require('express');
const axios = require('axios');
const crypto = require('crypto');
const path = require('path');
const app = express();
const PORT = process.env.PORT || 3000;
const cache = new Map();
const requests = new Map();
app.use(express.json({ limit: '10kb' }));
app.use((req,res,next)=>{res.set('X-Content-Type-Options','nosniff');res.set('X-Frame-Options','DENY');res.set('Referrer-Policy','no-referrer');res.set('Permissions-Policy','camera=(), microphone=(), geolocation=()');next();});
app.use(express.static(path.join(__dirname,'public')));
function rateLimit(req,res,next){const now=Date.now(), key=req.ip;const recent=(requests.get(key)||[]).filter(t=>now-t<60000);if(recent.length>=30){res.set('Retry-After','60');return res.status(429).json({error:'Too many checks. Please wait a minute.'});}recent.push(now);requests.set(key,recent);next();}
app.post('/api/breach-check',rateLimit,async(req,res)=>{
 const password=req.body?.password;
 if(typeof password!=='string'||password.length===0)return res.status(400).json({error:'Enter a password to check.'});
 if(password.length>256)return res.status(400).json({error:'Password is too long.'});
 const hash=crypto.createHash('sha1').update(password,'utf8').digest('hex').toUpperCase();
 const prefix=hash.slice(0,5), suffix=hash.slice(5);let body=cache.get(prefix);
 try{if(!body||body.expires<Date.now()){const r=await axios.get(`https://api.pwnedpasswords.com/range/${prefix}`,{timeout:12000,headers:{'User-Agent':'Password-Sentinel-Minor-Project/1.0','Add-Padding':'true'}});body={data:r.data,expires:Date.now()+300000};cache.set(prefix,body);}
 let count=0;for(const line of body.data.split(/\r?\n/)){const [s,n]=line.trim().split(':');if(s===suffix){count=Number(n)||0;break;}}
 res.json({available:true,breached:count>0,count,source:'HIBP Pwned Passwords'});
 }catch(e){console.error('HIBP request failed:',e.response?.status||e.code||e.message);res.status(502).json({error:'HIBP could not be reached. Check your internet connection and try again.',code:e.response?.status||e.code||'NETWORK_ERROR'});}
});
app.get('/api/health',(req,res)=>res.json({status:'ok'}));
app.get('*',(req,res)=>res.sendFile(path.join(__dirname,'public','index.html')));
app.listen(PORT,()=>console.log(`Password Sentinel running at http://localhost:${PORT}`));
