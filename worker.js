const VERSION = "1.3.0";
const SESSION_SECONDS = 4 * 60 * 60;
const ALLOWED_ORIGIN = "https://nhat207danghoccode.github.io";
const SITES = ["vaicanho", "tkbtest"];
const encoder = new TextEncoder();

function toBase64Url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function fromBase64Url(value) {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - base64.length % 4) % 4);
  return Uint8Array.from(atob(padded), c => c.charCodeAt(0));
}
async function sign(payload, secret) {
  const key = await crypto.subtle.importKey("raw", encoder.encode(secret), {name:"HMAC",hash:"SHA-256"}, false, ["sign"]);
  return toBase64Url(new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(payload))));
}
async function createToken(secret) {
  const payload = JSON.stringify({exp:Math.floor(Date.now()/1000)+SESSION_SECONDS,nonce:toBase64Url(crypto.getRandomValues(new Uint8Array(16)))});
  const encoded = toBase64Url(encoder.encode(payload));
  return encoded + "." + await sign(encoded, secret);
}
async function verifyToken(token, secret) {
  if (!token || !secret) return false;
  const parts = token.split(".");
  if (parts.length !== 2) return false;
  const expected = await sign(parts[0], secret);
  if (expected.length !== parts[1].length) return false;
  let diff = 0;
  for (let i=0;i<expected.length;i++) diff |= expected.charCodeAt(i) ^ parts[1].charCodeAt(i);
  if (diff !== 0) return false;
  try {
    const payload = JSON.parse(new TextDecoder().decode(fromBase64Url(parts[0])));
    return Number(payload.exp) > Math.floor(Date.now()/1000);
  } catch { return false; }
}
function validId(id) { return typeof id === "string" && /^[a-f0-9-]{32,64}$/i.test(id); }
function safeText(value, max=80) { return typeof value === "string" ? value.replace(/[<>\u0000-\u001f]/g,"").slice(0,max) : ""; }
function deviceKey(id) { return "device:" + id; }
async function readDevice(env,id) { return await env.DB.get(deviceKey(id),"json") || null; }
async function writeDevice(env,record) { await env.DB.put(deviceKey(record.id),JSON.stringify(record)); }
async function listDevices(env) {
  let cursor, out = [];
  do {
    const page = await env.DB.list({prefix:"device:",limit:1000,...(cursor?{cursor}:{})});
    for (const key of page.keys) {
      const item = await env.DB.get(key.name,"json");
      if (item) out.push(item);
    }
    cursor = page.list_complete ? undefined : page.cursor;
  } while (cursor);
  return out;
}
function siteState(record,site) {
  const now = Date.now();
  const ban = record.bans && (record.bans.all || record.bans[site]);
  if (ban && (ban.until === 0 || ban.until > now)) return {blocked:true,reason:"banned",until:ban.until};
  const kick = record.kicks && record.kicks[site];
  if (kick && kick.until > now) return {blocked:true,reason:"kicked",until:kick.until};
  return {blocked:false,reason:"allowed",until:0};
}
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const origin = request.headers.get("Origin");
    const headers = {
      "Content-Type":"application/json; charset=utf-8",
      "Cache-Control":"no-store",
      "Access-Control-Allow-Methods":"GET, POST, OPTIONS",
      "Access-Control-Allow-Headers":"Content-Type, Authorization",
      "Vary":"Origin"
    };
    const isDeviceCheck = url.pathname === "/api/device/check";
    const extra = String(env.ALLOWED_ORIGINS || "").split(",").map(x=>x.trim()).filter(Boolean);
    const originOk = origin === ALLOWED_ORIGIN || extra.includes(origin) || (isDeviceCheck && Boolean(origin));
    if (originOk) headers["Access-Control-Allow-Origin"] = origin;
    const response = (data,status=200) => Response.json(data,{status,headers});
    if (request.method === "OPTIONS") {
      if (!originOk) return new Response(null,{status:403});
      return new Response(null,{status:204,headers});
    }
    if (origin && !originOk) return response({error:"Origin not allowed"},403);
    if (url.pathname === "/health") return response({project:"NHAT DEVICE CONTROL",version:VERSION,status:"online",database:Boolean(env.DB)});
    if (url.pathname === "/api/status") return response({
      name:"NHAT DEVICE CONTROL",version:VERSION,status:"running",
      services:{backend:"online",database:env.DB?"connected":"not_configured",admin:env.ADMIN_PASSWORD&&env.SESSION_SECRET?"configured":"missing_secrets",device_api:"online"}
    });
    if (url.pathname === "/api/login" && request.method === "POST") {
      if (!env.ADMIN_PASSWORD || !env.SESSION_SECRET) return response({error:"Admin secrets are missing"},503);
      let body; try { body=await request.json(); } catch { return response({error:"Invalid JSON"},400); }
      if (typeof body.password!=="string" || body.password.length>256 || body.password!==env.ADMIN_PASSWORD) return response({error:"Invalid password"},401);
      return response({success:true,token:await createToken(env.SESSION_SECRET),expires_in:SESSION_SECONDS});
    }
    const auth = request.headers.get("Authorization") || "";
    const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
    if (url.pathname === "/api/logout" && request.method === "POST") return response({success:true});
    if (url.pathname === "/api/session" && request.method === "GET") {
      const valid=await verifyToken(token,env.SESSION_SECRET);
      return response({authenticated:valid},valid?200:401);
    }
    const adminPath = url.pathname.startsWith("/api/admin/");
    if (adminPath && !await verifyToken(token,env.SESSION_SECRET)) return response({error:"Unauthorized"},401);
    if (!env.DB) return response({error:"KV binding DB is missing"},503);

    if (url.pathname === "/api/device/check" && request.method === "POST") {
      let body; try { body=await request.json(); } catch { return response({error:"Invalid JSON"},400); }
      const site = body.site;
      const id = String(body.id || "");
      if (!SITES.includes(site) || !validId(id)) return response({error:"Invalid site or device ID"},400);
      const now = Date.now();
      let record = await readDevice(env,id);
      if (!record) record={id,createdAt:now,sites:{},bans:{},kicks:{}};
      if (!record.sites) record.sites={};
      const previous=record.sites[site] || {};
      record.sites[site]={
        firstSeen:previous.firstSeen || now,
        lastSeen:now,
        browser:safeText(body.browser,60),
        os:safeText(body.os,60),
        device:safeText(body.device,60)
      };
      await writeDevice(env,record);
      const state=siteState(record,site);
      return response({allowed:!state.blocked,reason:state.reason,until:state.until,site,serverTime:now});
    }

    if (url.pathname === "/api/admin/devices" && request.method === "GET") {
      const site=url.searchParams.get("site") || "all";
      if (site!=="all" && !SITES.includes(site)) return response({error:"Invalid site"},400);
      const all=await listDevices(env);
      const devices=all.filter(d=>site==="all" ? Object.keys(d.sites||{}).length>0 : Boolean(d.sites&&d.sites[site]))
        .map(d=>({
          id:d.id,createdAt:d.createdAt,sites:d.sites||{},bans:d.bans||{},kicks:d.kicks||{}
        }))
        .sort((a,b)=>Math.max(...Object.values(b.sites).map(x=>x.lastSeen||0))-Math.max(...Object.values(a.sites).map(x=>x.lastSeen||0)));
      return response({devices,total:devices.length,sites:SITES});
    }

    if (url.pathname === "/api/admin/devices/action" && request.method === "POST") {
      let body; try { body=await request.json(); } catch { return response({error:"Invalid JSON"},400); }
      const id=String(body.id||""), action=body.action, site=body.site;
      if (!validId(id) || !["kick","unkick","ban","unban"].includes(action) || !["all",...SITES].includes(site)) return response({error:"Invalid action, site or device ID"},400);
      const record=await readDevice(env,id);
      if (!record) return response({error:"Device not found"},404);
      if (!record.bans) record.bans={};
      if (!record.kicks) record.kicks={};
      const targets=site==="all"?SITES:[site];
      const now=Date.now();
      let until=0;
      if (action==="kick") {
        until=now+5*60*1000;
        for (const s of targets) record.kicks[s]={until,at:now};
      } else if (action==="unkick") {
        for (const s of targets) delete record.kicks[s];
      } else if (action==="ban") {
        const duration=body.duration;
        if (duration==="forever") until=0;
        else if ([3600,86400,604800].includes(Number(duration))) until=now+Number(duration)*1000;
        else return response({error:"Invalid ban duration"},400);
        const ban={until,at:now};
        if (site==="all") record.bans.all=ban;
        else record.bans[site]=ban;
      } else {
        if (site==="all") { delete record.bans.all; for(const s of SITES) delete record.bans[s]; }
        else delete record.bans[site];
      }
      await writeDevice(env,record);
      return response({success:true,action,site,until});
    }

    if (url.pathname === "/api/admin/config" && request.method === "GET") {
      const config=await env.DB.get("public_config","json");
      return response(config || {project:"NHAT DEVICE CONTROL",version:VERSION,status:"initialized"});
    }
    if (url.pathname === "/api/admin/config" && request.method === "POST") {
      let config; try { config=await request.json(); } catch { return response({error:"Invalid JSON"},400); }
      await env.DB.put("public_config",JSON.stringify(config));
      return response({success:true});
    }
    if (url.pathname === "/api/admin/device/count" && request.method === "GET") {
      const all=await listDevices(env);
      return response({total:all.length});
    }
    return response({project:"NHAT DEVICE CONTROL",version:VERSION,message:"Backend is running",endpoints:["/health","/api/status","/api/login","/api/session","/api/logout","/api/device/check","/api/admin/devices","/api/admin/devices/action"]});
  }
};