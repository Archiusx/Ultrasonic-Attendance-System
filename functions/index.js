// Deploy: firebase deploy --only functions,firestore:rules   (Blaze plan needed; free quota is plenty)
const {onCall,HttpsError}=require("firebase-functions/v2/https");
const admin=require("firebase-admin"),crypto=require("crypto");admin.initializeApp();const db=admin.firestore();
// ===== EDIT THESE 3 =====
const TEACHERS=["class11art@gmail.com"],ORIGIN="https://ultrasonic-attendance-system.vercel.app",RPID="ultrasonic-attendance-system.vercel.app";  // hosting URL & its hostname
const ROLL=/^B3(0[1-9]|[1-5]\d|6[0-4])$/,day=()=>new Date().toISOString().slice(0,10),bad=m=>{throw new HttpsError("failed-precondition",m);};
const who=r=>{if(!r.auth)throw new HttpsError("unauthenticated","Sign in with Google first");return r.auth;};
const isT=a=>TEACHERS.includes(a.token.email)&&a.token.email_verified===true,sw=()=>import("@simplewebauthn/server"),o={cors:true};
async function eat(uid){const ref=db.doc("chal/"+uid),s=await ref.get();await ref.delete();if(!s.exists||s.data().exp<Date.now())bad("Challenge expired — try again");return s.data().c;}   // one-time challenge
exports.whoami=onCall(o,async r=>{const a=who(r),q=await db.collection("rolls").where("uid","==",a.uid).limit(1).get();return{teacher:isT(a),roll:q.empty?null:q.docs[0].id,type:q.empty?null:q.docs[0].data().type};});
exports.challenge=onCall(o,async r=>{const a=who(r),ref=db.doc("chal/"+a.uid),s=await ref.get();
 if(s.exists&&Date.now()-s.data().t<3000)throw new HttpsError("resource-exhausted","Too fast — wait 3 seconds");   // slows PIN brute-force
 const c=crypto.randomBytes(32).toString("base64url");await ref.set({c,t:Date.now(),exp:Date.now()+12e4});return{c};});
exports.session=onCall(o,async r=>{const a=who(r);if(!isT(a))throw new HttpsError("permission-denied","Faculty only");
 const{pin,stop,qr}=r.data||{};if(!/^\d{4}$/.test(pin))bad("Bad PIN");const sid=day()+"-"+pin,ref=db.doc("sessions/"+sid);
 if(stop){await ref.set({active:false},{merge:true});return{sid};}
 const s=await ref.get(),d={pin,active:true};if(!s.exists)d.ts=Date.now();if(qr||!s.exists||!s.data().nonce)d.nonce=crypto.randomBytes(8).toString("hex");
 await ref.set(d,{merge:true});return{sid,nonce:d.nonce||s.data().nonce};});
exports.enroll=onCall(o,async r=>{const a=who(r),{roll,type,resp,jwk}=r.data||{};if(!ROLL.test(roll))bad("Bad roll");
 const c=await eat(a.uid),ref=db.doc("rolls/"+roll);
 if((await ref.get()).exists)bad("This roll is already locked to a phone. Ask faculty to reset it.");
 if(!(await db.collection("rolls").where("uid","==",a.uid).limit(1).get()).empty)bad("This Google account is already linked to another roll.");
 const d={uid:a.uid,email:a.token.email||"",type,ts:Date.now()};
 if(type==="fp"){const{verifyRegistrationResponse:v}=await sw();let x;try{x=await v({response:resp,expectedChallenge:c,expectedOrigin:ORIGIN,expectedRPID:RPID,requireUserVerification:true});}catch(e){bad("Fingerprint setup failed: "+e.message);}
  if(!x.verified)bad("Fingerprint setup failed");const ci=x.registrationInfo.credential;
  if(!(await db.collection("rolls").where("cred","==",ci.id).limit(1).get()).empty)bad("This phone credential is already used by another roll.");
  Object.assign(d,{cred:ci.id,pk:Buffer.from(ci.publicKey).toString("base64"),ctr:ci.counter});}
 else if(type==="dk"){if(!jwk||jwk.kty!=="EC"||jwk.crv!=="P-256")bad("Bad device key");d.jwk={kty:"EC",crv:"P-256",x:jwk.x,y:jwk.y};}
 else bad("Bad type");
 try{await ref.create(d);}catch(e){bad("This roll is already locked to a phone.");}return{ok:1};});
exports.mark=onCall(o,async r=>{const a=who(r),{roll,pin,type,resp,sig,nonce}=r.data||{};
 if(!ROLL.test(roll)||!/^\d{4}$/.test(pin))bad("Bad input");
 const rs=await db.doc("rolls/"+roll).get();if(!rs.exists||rs.data().uid!==a.uid||rs.data().type!==type)bad("This roll is not linked to this Google account / phone.");
 const R=rs.data(),c=await eat(a.uid),sid=day()+"-"+pin,sref=db.doc("sessions/"+sid),s0=await sref.get();
 if(!s0.exists||!s0.data().active||Date.now()-s0.data().ts>4*36e5)bad("No active session for this PIN");
 if(type==="fp"){const{verifyAuthenticationResponse:v}=await sw();let x;
  try{x=await v({response:resp,expectedChallenge:c,expectedOrigin:ORIGIN,expectedRPID:RPID,requireUserVerification:true,credential:{id:R.cred,publicKey:Buffer.from(R.pk,"base64"),counter:R.ctr}});}catch(e){bad("Fingerprint check failed: "+e.message);}
  if(!x.verified)bad("Fingerprint check failed");await rs.ref.update({ctr:x.authenticationInfo.newCounter});}
 else{let ok=false;try{ok=crypto.verify("sha256",Buffer.from(c+"|"+pin+"|"+nonce),{key:crypto.createPublicKey({key:R.jwk,format:"jwk"}),dsaEncoding:"ieee-p1363"},Buffer.from(sig,"base64"));}catch(e){}
  if(!ok)bad("Device signature invalid — use the phone you registered");}
 await db.runTransaction(async t=>{const s=await t.get(sref),ar=db.doc("attendance/"+sid+"-"+roll);
  if(type==="dk"){if(s.data().nonce!==nonce)bad("QR expired or already used — scan the latest one");t.update(sref,{nonce:crypto.randomBytes(8).toString("hex")});}   // QR dies after ONE scan
  if((await t.get(ar)).exists)bad("Already marked");
  t.set(ar,{uid:a.uid,roll,pin,sid,m:type,ts:new Date().toISOString()});});
 return{ok:1};});
