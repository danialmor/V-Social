const SCOPES = ["openid", "profile", "w_member_social"];
const CALLBACK = "/oauth/linkedin/callback";
const COOKIE = "__Host-vsocial-oauth";
const enc = new TextEncoder();
const dec = new TextDecoder();
const b64 = a => btoa(String.fromCharCode(...new Uint8Array(a))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
const bytes = s => Uint8Array.from(atob(s.replace(/-/g,"+").replace(/_/g,"/")), c=>c.charCodeAt(0));
const random = () => b64(crypto.getRandomValues(new Uint8Array(32)));
const hash = async s => b64(await crypto.subtle.digest("SHA-256", enc.encode(s)));
const headers = {"Cache-Control":"no-store", "Referrer-Policy":"no-referrer","X-Content-Type-Options":"nosniff","X-Frame-Options":"DENY","Content-Security-Policy":"default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'","Permissions-Policy":"camera=(), microphone=(), geolocation=()"};
const reply=(body,status=200,extra={})=>new Response(body,{status,headers:{...headers,"Content-Type":"text/plain; charset=utf-8",...extra}});
const redir=(location,cookie)=>reply(null,303,{Location:location,...(cookie?{"Set-Cookie":cookie}:{})});
const cookie=(value,age=600)=>COOKIE+"="+value+"; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age="+age;
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
function settings(env) {
  const {PUBLIC_ORIGIN,ACCESS_ISSUER,ACCESS_AUDIENCE,OWNER_EMAIL,LINKEDIN_CLIENT_ID,LINKEDIN_CLIENT_SECRET,TOKEN_ENCRYPTION_KEY_B64,DB}=env;
  if (![PUBLIC_ORIGIN,ACCESS_ISSUER,ACCESS_AUDIENCE,OWNER_EMAIL,LINKEDIN_CLIENT_ID,LINKEDIN_CLIENT_SECRET,TOKEN_ENCRYPTION_KEY_B64].every(v=>typeof v==="string"&&v.trim()&& !v.includes("REPLACE")) || !DB) throw Error("not configured");
  const origin=new URL(PUBLIC_ORIGIN), issuer=new URL(ACCESS_ISSUER);
  if(origin.protocol!=="https:"||origin.origin!==PUBLIC_ORIGIN||issuer.protocol!=="https:"||issuer.origin!==ACCESS_ISSUER||!issuer.hostname.endsWith(".cloudflareaccess.com")||bytes(TOKEN_ENCRYPTION_KEY_B64).length!==32)throw Error("bad config");
  return env;
}
export async function verifyAccess(request,env,fetcher,now) {
  const jwt=request.headers.get("Cf-Access-Jwt-Assertion");
  if(!jwt||jwt.length>12000)return null;
  try {
    const parts=jwt.split(".");
    if(parts.length!==3)return null;
    const [head,payload,sig]=parts;
    const h=JSON.parse(dec.decode(bytes(head))), p=JSON.parse(dec.decode(bytes(payload)));
    if(h.alg!=="RS256"||typeof h.kid!=="string"||p.iss!==env.ACCESS_ISSUER||!Array.isArray(p.aud)||!p.aud.includes(env.ACCESS_AUDIENCE)||
      typeof p.exp!=="number"||p.exp<=now||typeof p.iat!=="number"||p.iat>now+60||
      (p.nbf!==undefined&&(typeof p.nbf!=="number"||p.nbf>now+60))||
      typeof p.sub!=="string"||!p.sub||typeof p.email!=="string"||p.email.toLowerCase()!==env.OWNER_EMAIL.toLowerCase())return null;
    const jwks=await fetcher(env.ACCESS_ISSUER+"/cdn-cgi/access/certs",{redirect:"error",cache:"no-store"});
    if(!jwks.ok)return null;
    const {keys}=await jwks.json();
    const jwk=keys.find(k=>k.kid===h.kid&&k.kty==="RSA"&&(!k.alg||k.alg==="RS256")&&(!k.use||k.use==="sig"));
    if(!jwk)return null;
    const key=await crypto.subtle.importKey("jwk",jwk,{name:"RSASSA-PKCS1-v1_5",hash:"SHA-256"},false,["verify"]);
    if(!await crypto.subtle.verify("RSASSA-PKCS1-v1_5",key,bytes(sig),enc.encode(head+"."+payload)))return null;
    return {sub:p.sub};
  } catch {return null;}
}
async function encryptToken(value,env,owner) {
  const key=await crypto.subtle.importKey("raw",bytes(env.TOKEN_ENCRYPTION_KEY_B64),"AES-GCM",false,["encrypt"]);
  const iv=crypto.getRandomValues(new Uint8Array(12));
  const ct=await crypto.subtle.encrypt({name:"AES-GCM",iv,additionalData:enc.encode("linkedin:"+owner)},key,enc.encode(value));
  return {iv:b64(iv),ciphertext:b64(ct)};
}
function browserCookie(request) {
  const values=(request.headers.get("Cookie")||"").split(";").map(s=>s.trim()).filter(s=>s.startsWith(COOKIE+"="));
  return values.length===1?values[0].slice(COOKIE.length+1):"";
}
function page(row,message){
  const valid=row&&row.expires_at>message.now;
  const status=valid?"Connected as "+esc(row.display_name||"LinkedIn member")+"; expires "+esc(new Date(row.expires_at*1000).toISOString()):row?"Authorization expired. Reconnect to restore access.":"Not connected";
  return reply("<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width, initial-scale=1'><title>V-Social private account portal</title><h1>V-Social: LinkedIn</h1><p>"+status+"</p><p>"+esc(message.text)+"</p><form method=post action=/oauth/linkedin/start><button>Connect / reconnect LinkedIn</button></form><form method=post action=/oauth/linkedin/disconnect><button>Disconnect locally</button></form><p>No posts will be published by this portal. For revocation at LinkedIn, remove V-Social in LinkedIn account settings.</p></html>",200,{"Content-Type":"text/html; charset=utf-8"});
}
export async function handle(request,rawEnv,{fetcher=fetch,now=Math.floor(Date.now()/1000)}={}) {
  try {
    const env=settings(rawEnv),u=new URL(request.url);
    if(u.origin!==env.PUBLIC_ORIGIN)return reply("Not found",404);
    const owner=await verifyAccess(request,env,fetcher,now);
    if(!owner)return reply("Access denied",403);
    const db=env.DB;
    if(request.method==="POST"&&request.headers.get("Origin")!==env.PUBLIC_ORIGIN)return reply("Forbidden",403);
    if(request.method==="GET"&&u.pathname==="/"){
      const row=await db.prepare("SELECT display_name,expires_at FROM linkedin_tokens WHERE owner_id=?").bind(owner.sub).first();
      const labels={connected:"LinkedIn authorization saved.",denied:"Authorization declined.",failed:"Authorization failed; try again."};
      return page(row,{now,text:labels[u.searchParams.get("result")]||""});
    }
    if(request.method==="POST"&&u.pathname==="/oauth/linkedin/start"){
      const state=random(), session=random();
      await db.batch([db.prepare("DELETE FROM linkedin_states WHERE expires_at<=? OR owner_id=?").bind(now,owner.sub),db.prepare("INSERT INTO linkedin_states(state_hash,owner_id,session_hash,expires_at) VALUES(?,?,?,?)").bind(await hash(state),owner.sub,await hash(session),now+600)]);
      const auth=new URL("https://www.linkedin.com/oauth/v2/authorization");
      auth.search=new URLSearchParams({response_type:"code",client_id:env.LINKEDIN_CLIENT_ID,redirect_uri:env.PUBLIC_ORIGIN+CALLBACK,state,scope:SCOPES.join(" ")});
      return redir(auth.href,cookie(session));
    }
    if(request.method==="GET"&&u.pathname===CALLBACK){
      const state=u.searchParams.get("state"),session=browserCookie(request);
      if(!/^[A-Za-z0-9_-]{43}$/.test(state||"")||!/^[A-Za-z0-9_-]{43}$/.test(session)||u.searchParams.getAll("state").length!==1)return reply("Invalid session",400);
      // Atomic DELETE ... RETURNING ensures a replay cannot exchange the code twice.
      const consumed=await db.prepare("DELETE FROM linkedin_states WHERE state_hash=? AND owner_id=? AND session_hash=? AND expires_at>? RETURNING state_hash").bind(await hash(state),owner.sub,await hash(session),now).first();
      if(!consumed)return reply("Invalid or expired session",400);
      if(u.searchParams.has("error"))return redir("/?result=denied",cookie("",0));
      const code=u.searchParams.get("code");
      if(!code||code.length>8192||u.searchParams.getAll("code").length!==1)return redir("/?result=failed",cookie("",0));
      try {
        const exchange=await fetcher("https://www.linkedin.com/oauth/v2/accessToken",{method:"POST",redirect:"error",headers:{"Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams({grant_type:"authorization_code",code,redirect_uri:env.PUBLIC_ORIGIN+CALLBACK,client_id:env.LINKEDIN_CLIENT_ID,client_secret:env.LINKEDIN_CLIENT_SECRET})});
        if(!exchange.ok)throw Error("exchange");
        const token=await exchange.json();
        if(typeof token.access_token!=="string"||!token.access_token||token.access_token.length>12000||!Number.isSafeInteger(token.expires_in)||token.expires_in<60||token.expires_in>31536000||(token.scope!==undefined&&(typeof token.scope!=="string"||!SCOPES.every(s=>token.scope.split(/[ ,]+/).includes(s)))))throw Error("token");
        const info=await fetcher("https://api.linkedin.com/v2/userinfo",{redirect:"error",headers:{Authorization:"Bearer "+token.access_token}});
        if(!info.ok)throw Error("userinfo");
        const profile=await info.json();
        if(typeof profile.sub!=="string"||!profile.sub||profile.sub.length>512)throw Error("identity");
        const encrypted=await encryptToken(token.access_token,env,owner.sub);
        await db.prepare("INSERT INTO linkedin_tokens(owner_id,member_id,display_name,iv,ciphertext,expires_at) VALUES(?,?,?,?,?,?) ON CONFLICT(owner_id) DO UPDATE SET member_id=excluded.member_id,display_name=excluded.display_name,iv=excluded.iv,ciphertext=excluded.ciphertext,expires_at=excluded.expires_at").bind(owner.sub,profile.sub,typeof profile.name==="string"?profile.name.slice(0,200):"",encrypted.iv,encrypted.ciphertext,now+token.expires_in).run();
        return redir("/?result=connected",cookie("",0));
      }catch{return redir("/?result=failed",cookie("",0));}
    }
    if(request.method==="POST"&&u.pathname==="/oauth/linkedin/disconnect"){
      await db.batch([db.prepare("DELETE FROM linkedin_tokens WHERE owner_id=?").bind(owner.sub),db.prepare("DELETE FROM linkedin_states WHERE owner_id=?").bind(owner.sub)]);
      return redir("/",cookie("",0));
    }
    return reply("Not found",404);
  }catch{return reply("Private portal unavailable",503);}
}
export default {fetch(request,env){return handle(request,env);}};
