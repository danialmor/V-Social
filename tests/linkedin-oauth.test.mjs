import test from "node:test";
import assert from "node:assert/strict";
import {handle} from "../linkedin-worker/src/index.mjs";
const NOW=1800000000, ORIGIN="https://owner.example.com", ISSUER="https://team.cloudflareaccess.com", OWNER="owner@example.com";
const KEY=await crypto.subtle.generateKey({name:"RSASSA-PKCS1-v1_5",modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:"SHA-256"},true,["sign","verify"]);
const jwk={...await crypto.subtle.exportKey("jwk",KEY.publicKey),kid:"fixture",alg:"RS256"};
const b64=x=>Buffer.from(x).toString("base64url");
async function jwt(claims={},head={}){const data=b64(JSON.stringify({alg:"RS256",kid:"fixture",...head}))+"."+b64(JSON.stringify({iss:ISSUER,aud:["audience"],sub:"owner-subject",email:OWNER,iat:NOW-10,exp:NOW+3600,...claims}));return data+"."+b64(await crypto.subtle.sign("RSASSA-PKCS1-v1_5",KEY.privateKey,new TextEncoder().encode(data)))}
class FakeDB{
 states=new Map(); tokens=new Map();
 prepare(sql){const db=this;let a;const stmt={bind(...args){a=args;return stmt},async first(){if(sql.startsWith("SELECT")){const r=db.tokens.get(a[0]);return r&&{display_name:r.display_name,expires_at:r.expires_at}}if(sql.includes("RETURNING")){const s=db.states.get(a[0]);if(s&&s.owner===a[1]&&s.session===a[2]&&s.exp>a[3]){db.states.delete(a[0]);return {state_hash:a[0]}}return null}throw Error(sql)},async run(){if(sql.startsWith("INSERT INTO linkedin_states"))db.states.set(a[0],{owner:a[1],session:a[2],exp:a[3]});else if(sql.startsWith("DELETE FROM linkedin_states")){for(const [k,v] of db.states){if(a.length===2?v.exp<=a[0]||v.owner===a[1]:v.owner===a[0])db.states.delete(k)}}else if(sql.startsWith("INSERT INTO linkedin_tokens"))db.tokens.set(a[0],{id:a[1],display_name:a[2],iv:a[3],ciphertext:a[4],expires_at:a[5]});else if(sql.startsWith("DELETE FROM linkedin_tokens"))db.tokens.delete(a[0]);else throw Error(sql);return {success:true}}};return stmt}
 async batch(stmts){return Promise.all(stmts.map(s=>s.run()))}
}
async function fixture(claims={}){
 const db=new FakeDB(),auth=await jwt(claims),calls=[];
 const env={PUBLIC_ORIGIN:ORIGIN,ACCESS_ISSUER:ISSUER,ACCESS_AUDIENCE:"audience",OWNER_EMAIL:OWNER,LINKEDIN_CLIENT_ID:"fixture-id",LINKEDIN_CLIENT_SECRET:"fixture-secret",TOKEN_ENCRYPTION_KEY_B64:b64(crypto.getRandomValues(new Uint8Array(32))),DB:db};
 const fetcher=async(url,opt)=>{calls.push(String(url));if(url===ISSUER+"/cdn-cgi/access/certs")return Response.json({keys:[jwk]});if(url==="https://www.linkedin.com/oauth/v2/accessToken"){assert.equal(opt.body.get("client_secret"),"fixture-secret");assert.equal(opt.body.get("redirect_uri"),ORIGIN+"/oauth/linkedin/callback");return Response.json({access_token:"fixture-access-token-unique",expires_in:3600,scope:"openid profile w_member_social"})}if(url==="https://api.linkedin.com/v2/userinfo"){assert.equal(opt.headers.Authorization,"Bearer fixture-access-token-unique");return Response.json({sub:"linkedin-person-id",name:"<script>owner</script>"})}throw Error("unexpected fetch")};
 async function call(path,opts={}){const {now=NOW,token=auth,h={},method="GET",origin=ORIGIN,environment=env,network=fetcher}=opts;return handle(new Request(origin+path,{method,headers:{...(token?{"Cf-Access-Jwt-Assertion":token}:{}),...h}}),environment,{fetcher:network,now})}
 async function start(){const x=await call("/oauth/linkedin/start",{method:"POST",h:{Origin:ORIGIN}});assert.equal(x.status,303);const target=new URL(x.headers.get("location"));assert.equal(target.origin,"https://www.linkedin.com");assert.equal(target.searchParams.get("scope"),"openid profile w_member_social");return {path:"/oauth/linkedin/callback?code=auth-code&state="+target.searchParams.get("state"),cookie:x.headers.get("set-cookie").split(";")[0]}}
 return {db,env,calls,call,start};
}
test("owner JWT required, exact issuer/audience/email, signature, expiry, fail closed",async()=>{
 const f=await fixture();assert.equal((await f.call("/",{token:""})).status,403);
 for(const claims of [{email:"other@example.com"},{aud:["wrong"]},{iss:"https://other.cloudflareaccess.com"},{exp:NOW},{nbf:NOW+300}]){
  assert.equal((await f.call("/",{token:await jwt(claims)})).status,403);
 }
 const signed=await jwt(); const pieces=signed.split(".");pieces[2]="AA";assert.equal((await f.call("/",{token:pieces.join(".")})).status,403);
 assert.equal((await f.call("/",{origin:"https://wrong.example.com"})).status,404);
 assert.equal((await f.call("/",{environment:{...f.env,TOKEN_ENCRYPTION_KEY_B64:"bad"}})).status,503);
 assert.equal((await f.call("/",{network:async()=>{throw Error("offline")}})).status,403);
});
test("same-origin POST and session-bound state mismatch/expiry/replay",async()=>{
 const f=await fixture();
 assert.equal((await f.call("/oauth/linkedin/start",{method:"POST",h:{Origin:"https://evil.example.com"}})).status,403);
 const a=await f.start();
 assert.equal((await f.call(a.path,{h:{Cookie:a.cookie.replace(/=.*/,"="+"A".repeat(43))}})).status,400);
 assert.equal((await f.call(a.path,{h:{Cookie:a.cookie},token:await jwt({sub:"different-subject"})})).status,400);
 assert.equal((await f.call(a.path,{h:{Cookie:a.cookie},now:NOW+601})).status,400);
 assert.equal(f.calls.filter(x=>x.endsWith("/accessToken")).length,0);
 const b=await f.start();assert.equal((await f.call(a.path,{h:{Cookie:a.cookie}})).status,400);
 const result=await f.call(b.path,{h:{Cookie:b.cookie}});assert.equal(result.status,303);assert.equal(result.headers.get("location"),"/?result=connected");
 assert.equal((await f.call(b.path,{h:{Cookie:b.cookie}})).status,400);
 assert.equal(f.calls.filter(x=>x.endsWith("/accessToken")).length,1);
});
test("credentials never in responses or storage plaintext: encrypted token and safe status",async()=>{
 const f=await fixture(),a=await f.start(),r=await f.call(a.path,{h:{Cookie:a.cookie}});
 assert.equal(r.headers.get("cache-control"),"no-store");
 assert.doesNotMatch(JSON.stringify([...r.headers]),/fixture-access-token-unique|fixture-secret|auth-code/);
 const rec=f.db.tokens.get("owner-subject");assert.ok(rec.ciphertext);assert.doesNotMatch(JSON.stringify(rec),/fixture-access-token-unique/);
 const key=await crypto.subtle.importKey("raw",Buffer.from(f.env.TOKEN_ENCRYPTION_KEY_B64,"base64url"),"AES-GCM",false,["decrypt"]);
 const plain=await crypto.subtle.decrypt({name:"AES-GCM",iv:Buffer.from(rec.iv,"base64url"),additionalData:new TextEncoder().encode("linkedin:owner-subject")},key,Buffer.from(rec.ciphertext,"base64url"));
 assert.equal(Buffer.from(plain).toString(),"fixture-access-token-unique");
 const page=await (await f.call("/")).text();assert.match(page,/Connected as &lt;script&gt;/);assert.doesNotMatch(page,/fixture-access-token-unique|fixture-secret/);
 assert.match(await (await f.call("/",{now:NOW+3601,token:await jwt({exp:NOW+7200})})).text(),/Authorization expired/);
 assert.equal((await f.call("/oauth/linkedin/disconnect",{method:"POST",h:{Origin:ORIGIN}})).status,303);
 assert.equal(f.db.tokens.size,0);assert.match(await (await f.call("/")).text(),/Not connected/);
 assert.equal((await f.call("/publish",{method:"POST",h:{Origin:ORIGIN}})).status,404);
});
test("denied callback consumes state and no token exchange",async()=>{
 const f=await fixture(),a=await f.start();const path=a.path.replace("code=auth-code","error=access_denied");
 assert.equal((await f.call(path,{h:{Cookie:a.cookie}})).headers.get("location"),"/?result=denied");
 assert.equal((await f.call(a.path,{h:{Cookie:a.cookie}})).status,400);
 assert.equal(f.calls.filter(x=>x.endsWith("/accessToken")).length,0);
});
