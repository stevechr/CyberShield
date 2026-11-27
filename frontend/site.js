const API="/api";
async function api(path,options={}) {
  const headers=new Headers(options.headers||{});
  if(options.body && !(options.body instanceof FormData)) headers.set("Content-Type","application/json");
  const csrf=document.cookie.match(/(?:^|; )cs_csrf=([^;]+)/);
  if(!["GET","HEAD"].includes((options.method||"GET").toUpperCase()) && csrf) headers.set("X-CSRF-Token",decodeURIComponent(csrf[1]));
  const r=await fetch(API+path,{...options,headers,credentials:"include",cache:"no-store"});
  const data=await r.json().catch(()=>({}));
  if(!r.ok) throw new Error(data.detail||`Request failed (${r.status})`);
  return data;
}
document.addEventListener("DOMContentLoaded",()=>{
  const form=document.querySelector("[data-lead-form]");
  if(form) form.addEventListener("submit",async e=>{
    e.preventDefault(); const out=form.querySelector("[data-result]");
    try{
      const payload=Object.fromEntries(new FormData(form).entries());
      const r=await api("/public/leads",{method:"POST",body:JSON.stringify(payload)});
      out.className="notice";out.textContent=r.message;form.reset();
    }catch(err){out.className="notice error";out.textContent=err.message;}
  });
  const plans=document.querySelector("[data-plans]");
  if(plans) api("/billing/plans").then(rows=>{
    plans.innerHTML=rows.map(p=>`<article class="card price-card ${p.slug==="advanced-security"?"featured":""}">
      <span class="eyebrow">${p.slug==="advanced-security"?"ADVANCED":"STARTER"}</span><h3>${p.name}</h3>
      <div class="price">${p.currency==="LKR"?"LKR "+Number(p.amount_minor).toLocaleString("en-LK"):"$"+(p.amount_minor/100).toFixed(2)}<small> / month</small></div><p>${p.description}</p>
      <ul class="feature-list">${Object.entries(p.features||{}).filter(([k,v])=>v).map(([k])=>`<li>${k.replaceAll("_"," ")}</li>`).join("")}</ul>
      <a class="btn primary" href="/portal.html">Start securely</a></article>`).join("");
  }).catch(()=>{plans.textContent="Pricing service is temporarily unavailable.";});
  const verify=document.querySelector("[data-verify-email]");
  if(verify){
    const token=new URLSearchParams(location.search).get("token");
    if(!token){verify.textContent="Verification token is missing.";return;}
    api("/auth/verify-email?token="+encodeURIComponent(token)).then(r=>{
      verify.className="notice";verify.textContent=r.message+" Go to Customer Portal to sign in.";
    }).catch(e=>{verify.className="notice error";verify.textContent=e.message;});
  }
});
