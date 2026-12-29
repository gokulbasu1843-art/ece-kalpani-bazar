require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const crypto = require('crypto');
const path = require('path');
const app = express();
app.use(cors());
app.use(express.json({limit:'2mb'}));
app.use(express.static(path.join(__dirname,'public')));

const MONGODB_URI = process.env.MONGODB_URI;
if (!MONGODB_URI) console.error('MONGODB_URI is missing. Add it to your environment variables.');

const userSchema = new mongoose.Schema({
  name:{type:String,required:true,trim:true}, email:{type:String,required:true,unique:true,lowercase:true,trim:true},
  passwordHash:{type:String}, password:{type:String,select:false}, googleAccount:{type:Boolean,default:false}
},{timestamps:true});
const User = mongoose.model('User',userSchema);
const siteSchema = new mongoose.Schema({key:{type:String,unique:true}, data:{type:mongoose.Schema.Types.Mixed,required:true}},{timestamps:true});
const Site = mongoose.model('SiteContent',siteSchema);

const defaults = {
  notice:'🎓 Admissions Open for 2026-27 Session | PGDCA • ADCA • DCA • Tally Prime + GST • Excel',
  heroTitle:'Learn Computer Skills For Your Bright Future 💻',
  heroText:'PGDCA | ADCA | DCA | Advanced Excel | Tally Prime | Professional Computer Training',
  heroImage:'images/posterece.jpeg',
  courses:['💻 PGDCA','🖥️ ADCA','📚 DCA','CCA','MS Office','Adobe Photoshop','🧾 Tally - GST','Coding','🌐 Web Designing','🛒 E-Commerce'],
  gallery:[{title:'🏫 Classroom',image:''},{title:'👨‍🎓 Students',image:''},{title:'💻 Computer Lab',image:''},{title:'🏆 Certificate Distribution',image:''}],
  notes:[{title:'Computer Fundamentals',id:'CF101',url:'/notes/cf101.html'},{title:'Excel Notes',id:'EX202',url:'/notes/ex202.html'},{title:'Computer Lab Notes',id:'CL204',url:'/notes/cl204.html'}],
  contacts:['+91 6000181843','+91 9707892719','+91 6002614385'], whatsapp:'918453670810', footer:'© 2026 ECE Kalpani Bazar | Kalpani Bazar | Developed by GB'
};

function hashPassword(password,salt=crypto.randomBytes(16).toString('hex')) {
  const hash=crypto.scryptSync(password,salt,64).toString('hex'); return `${salt}:${hash}`;
}
function verifyPassword(password,stored) {
  if(!stored || !stored.includes(':')) return false;
  const [salt,hash]=stored.split(':'); const test=crypto.scryptSync(password,salt,64);
  return crypto.timingSafeEqual(test,Buffer.from(hash,'hex'));
}
function signToken(payload) {
  const body=Buffer.from(JSON.stringify({...payload,exp:Date.now()+8*60*60*1000})).toString('base64url');
  const sig=crypto.createHmac('sha256',process.env.ADMIN_TOKEN_SECRET).update(body).digest('base64url'); return `${body}.${sig}`;
}
function requireAdmin(req,res,next) {
  const token=(req.headers.authorization||'').replace(/^Bearer\s+/i,'');
  try {
    const [body,sig]=token.split('.');
    const expected=crypto.createHmac('sha256',process.env.ADMIN_TOKEN_SECRET||'').update(body||'').digest('base64url');
    if(!body||!sig||!crypto.timingSafeEqual(Buffer.from(sig),Buffer.from(expected))) throw Error();
    const data=JSON.parse(Buffer.from(body,'base64url').toString()); if(data.exp<Date.now()||data.role!=='admin') throw Error();
    next();
  } catch { res.status(401).json({success:false,message:'Admin session expired. Please log in again.'}); }
}

app.get('/api/site',async(req,res)=>{
  try { const saved=await Site.findOne({key:'main'}); res.json(saved?.data||defaults); }
  catch(e){res.status(500).json({message:'Could not load site content'});}
});
app.put('/api/site',requireAdmin,async(req,res)=>{
  try {
    const d=req.body;
    if(!d||typeof d!=='object'||Array.isArray(d)) return res.status(400).json({message:'Invalid site data'});
    const saved=await Site.findOneAndUpdate({key:'main'},{$set:{data:d}},{upsert:true,new:true});
    res.json({success:true,data:saved.data});
  } catch(e){res.status(500).json({message:e.message});}
});

app.post('/admin-login',async(req,res)=>{
  const {email,password}=req.body||{};
  if(!process.env.ADMIN_EMAIL||!process.env.ADMIN_PASSWORD||!process.env.ADMIN_TOKEN_SECRET) return res.status(503).json({success:false,message:'Admin credentials are not configured on the server.'});
  if(email===process.env.ADMIN_EMAIL && password===process.env.ADMIN_PASSWORD) return res.json({success:true,token:signToken({role:'admin',email})});
  res.status(401).json({success:false,message:'Invalid admin email or password.'});
});

app.post('/register',async(req,res)=>{
 try {
  const name=String(req.body.name||'').trim(), email=String(req.body.email||'').trim().toLowerCase(), password=String(req.body.password||'');
  if(!name||!/^\S+@\S+\.\S+$/.test(email)||password.length<6) return res.status(400).json({success:false,message:'Enter valid details. Password must be at least 6 characters.'});
  if(await User.findOne({email})) return res.status(409).json({success:false,message:'Email already registered.'});
  await User.create({name,email,passwordHash:hashPassword(password)});
  res.json({success:true,message:'Account created successfully'});
 } catch(e){res.status(500).json({success:false,message:e.code===11000?'Email already registered.':e.message});}
});
app.post('/login',async(req,res)=>{
 try {
  const email=String(req.body.email||'').trim().toLowerCase(), password=String(req.body.password||'');
  const user=await User.findOne({email}).select('+password');
  if(!user) return res.status(401).json({success:false,message:'Invalid email or password.'});
  let ok=verifyPassword(password,user.passwordHash);
  // Migrate old plain-text accounts to scrypt hash after their first successful login.
  if(!ok && user.password && user.password===password){user.passwordHash=hashPassword(password);user.password=undefined;await user.save();ok=true;}
  if(!ok) return res.status(401).json({success:false,message:'Invalid email or password.'});
  res.json({success:true,name:user.name,email:user.email});
 } catch(e){res.status(500).json({success:false,message:'Login failed.'});}
});
app.post('/forgot-password',(req,res)=>res.json({success:true,message:'For account security, password recovery is handled by the institute administrator. Please contact ECE Computer Center.'}));
app.post('/google-login',async(req,res)=>{
 try {const name=String(req.body.name||'Google Student'),email=String(req.body.email||'').toLowerCase(); if(!email)return res.status(400).json({success:false}); let user=await User.findOne({email}); if(!user) user=await User.create({name,email,googleAccount:true}); res.json({success:true,name:user.name,email:user.email});}
 catch(e){res.status(500).json({success:false,message:e.message});}
});
app.get('/api/admin/students',requireAdmin,async(req,res)=>{
 try {const users=await User.find().select('name email googleAccount createdAt').sort({createdAt:-1});res.json(users);}
 catch(e){res.status(500).json({message:e.message});}
});
app.delete('/api/admin/students/:id',requireAdmin,async(req,res)=>{
 try {const result=await User.findByIdAndDelete(req.params.id);if(!result)return res.status(404).json({message:'Student not found'});res.json({success:true});}
 catch(e){res.status(400).json({message:'Invalid student ID'});}
});

const noticeSchema = new mongoose.Schema({
  title:{type:String,required:true,trim:true},
  category:{type:String,enum:['Holiday','Examination'],required:true},
  description:{type:String,required:true,trim:true},
  issueDate:{type:Date,default:Date.now},
  eventDate:{type:Date,default:null},
  pdfUrl:{type:String,default:''},
  published:{type:Boolean,default:true}
},{timestamps:true});
const Notice = mongoose.models.ECENotice || mongoose.model('ECENotice',noticeSchema);

app.get('/api/notices',async(req,res)=>{
  try {
    const rows=await Notice.find({published:true}).sort({issueDate:-1,createdAt:-1}).lean();
    res.json(rows);
  } catch(e){res.status(500).json({message:'Could not load notices'});}
});
app.get('/api/admin/notices',requireAdmin,async(req,res)=>{
  try {res.json(await Notice.find().sort({createdAt:-1}).lean());}
  catch(e){res.status(500).json({message:'Could not load notices'});}
});
app.post('/api/admin/notices',requireAdmin,async(req,res)=>{
  try {
    const b=req.body||{};
    if(!String(b.title||'').trim()||!['Holiday','Examination'].includes(b.category)||!String(b.description||'').trim())
      return res.status(400).json({message:'Title, category and description are required.'});
    if(b.pdfUrl && !/^https?:\/\//i.test(String(b.pdfUrl))) return res.status(400).json({message:'PDF URL must begin with http:// or https://'});
    const row=await Notice.create({title:b.title,category:b.category,description:b.description,issueDate:b.issueDate||Date.now(),eventDate:b.eventDate||null,pdfUrl:b.pdfUrl||'',published:b.published!==false});
    res.status(201).json(row);
  } catch(e){res.status(400).json({message:e.message});}
});
app.put('/api/admin/notices/:id',requireAdmin,async(req,res)=>{
  try {
    const b=req.body||{};
    if(!String(b.title||'').trim()||!['Holiday','Examination'].includes(b.category)||!String(b.description||'').trim())
      return res.status(400).json({message:'Title, category and description are required.'});
    if(b.pdfUrl && !/^https?:\/\//i.test(String(b.pdfUrl))) return res.status(400).json({message:'PDF URL must begin with http:// or https://'});
    const row=await Notice.findByIdAndUpdate(req.params.id,{title:b.title,category:b.category,description:b.description,issueDate:b.issueDate||Date.now(),eventDate:b.eventDate||null,pdfUrl:b.pdfUrl||'',published:b.published!==false},{new:true,runValidators:true});
    if(!row)return res.status(404).json({message:'Notice not found'});
    res.json(row);
  } catch(e){res.status(400).json({message:e.message});}
});
app.delete('/api/admin/notices/:id',requireAdmin,async(req,res)=>{
  try {const row=await Notice.findByIdAndDelete(req.params.id);if(!row)return res.status(404).json({message:'Notice not found'});res.json({success:true});}
  catch(e){res.status(400).json({message:'Invalid notice ID'});}
});

app.get('/health',(req,res)=>res.json({ok:true}));
const PORT=process.env.PORT||3000;
if(MONGODB_URI) mongoose.connect(MONGODB_URI).then(()=>console.log('MongoDB connected')).catch(e=>console.error('MongoDB connection failed:',e.message));
app.listen(PORT,()=>console.log(`ECE website running on ${PORT}`));
