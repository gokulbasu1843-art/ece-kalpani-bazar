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


// Institute management collections
const admissionSchema = new mongoose.Schema({
  name:{type:String,required:true,trim:true}, phone:{type:String,required:true,trim:true},
  email:{type:String,default:'',trim:true,lowercase:true}, guardian:{type:String,default:'',trim:true},
  course:{type:String,required:true,trim:true}, address:{type:String,default:''},
  totalFee:{type:Number,default:0,min:0}, status:{type:String,enum:['Enquiry','Admitted','Active','Completed','Cancelled'],default:'Admitted'},
  admissionDate:{type:Date,default:Date.now}
},{timestamps:true});
const Admission = mongoose.model('Admission',admissionSchema);
const feeSchema = new mongoose.Schema({
  student:{type:mongoose.Schema.Types.ObjectId,ref:'Admission',required:true}, amount:{type:Number,required:true,min:0.01},
  method:{type:String,enum:['Cash','UPI','Bank Transfer','Card','Online','Other'],default:'Cash'},
  transactionId:{type:String,default:''}, status:{type:String,enum:['Paid','Pending','Failed','Refunded'],default:'Paid'},
  paidAt:{type:Date,default:Date.now}, note:{type:String,default:''}
},{timestamps:true});
const FeePayment = mongoose.model('FeePayment',feeSchema);
const attendanceSchema = new mongoose.Schema({
  student:{type:mongoose.Schema.Types.ObjectId,ref:'Admission',required:true},
  date:{type:String,required:true}, status:{type:String,enum:['Present','Absent','Late','Leave'],required:true},
  remarks:{type:String,default:''}
},{timestamps:true});
attendanceSchema.index({student:1,date:1},{unique:true});
const Attendance = mongoose.model('Attendance',attendanceSchema);
function cleanText(v,max=300){return String(v??'').trim().slice(0,max)}
function validId(id){return mongoose.isValidObjectId(id)}

// Admissions
app.get('/api/admin/admissions',requireAdmin,async(req,res)=>{try{res.json(await Admission.find().sort({createdAt:-1}).lean())}catch(e){res.status(500).json({message:e.message})}});
app.post('/api/admin/admissions',requireAdmin,async(req,res)=>{try{const b=req.body||{};if(!cleanText(b.name)||!cleanText(b.phone)||!cleanText(b.course))return res.status(400).json({message:'Name, phone and course are required.'});const row=await Admission.create({name:cleanText(b.name),phone:cleanText(b.phone,30),email:cleanText(b.email,150).toLowerCase(),guardian:cleanText(b.guardian),course:cleanText(b.course),address:cleanText(b.address,1000),totalFee:Math.max(0,Number(b.totalFee)||0),status:['Enquiry','Admitted','Active','Completed','Cancelled'].includes(b.status)?b.status:'Admitted',admissionDate:b.admissionDate?new Date(b.admissionDate):new Date()});res.status(201).json(row)}catch(e){res.status(400).json({message:e.message})}});
app.put('/api/admin/admissions/:id',requireAdmin,async(req,res)=>{try{if(!validId(req.params.id))return res.status(400).json({message:'Invalid admission ID'});const b=req.body||{};const update={};['name','phone','email','guardian','course','address','status'].forEach(k=>{if(b[k]!==undefined)update[k]=cleanText(b[k],k==='address'?1000:300)});if(b.totalFee!==undefined)update.totalFee=Math.max(0,Number(b.totalFee)||0);if(b.admissionDate)update.admissionDate=new Date(b.admissionDate);const row=await Admission.findByIdAndUpdate(req.params.id,update,{new:true,runValidators:true});if(!row)return res.status(404).json({message:'Admission not found'});res.json(row)}catch(e){res.status(400).json({message:e.message})}});
app.delete('/api/admin/admissions/:id',requireAdmin,async(req,res)=>{try{if(!validId(req.params.id))return res.status(400).json({message:'Invalid admission ID'});await Admission.findByIdAndDelete(req.params.id);await FeePayment.deleteMany({student:req.params.id});await Attendance.deleteMany({student:req.params.id});res.json({success:true})}catch(e){res.status(400).json({message:e.message})}});

// Fee collection and payment ledger. Online entries are reports only until a payment gateway is connected.
app.get('/api/admin/fees',requireAdmin,async(req,res)=>{try{const rows=await FeePayment.find().populate('student','name phone course').sort({paidAt:-1}).lean();res.json(rows)}catch(e){res.status(500).json({message:e.message})}});
app.post('/api/admin/fees',requireAdmin,async(req,res)=>{try{const b=req.body||{};if(!validId(b.student)||!(Number(b.amount)>0))return res.status(400).json({message:'Choose a student and enter an amount greater than zero.'});if(!await Admission.exists({_id:b.student}))return res.status(404).json({message:'Student admission not found.'});const row=await FeePayment.create({student:b.student,amount:Number(b.amount),method:['Cash','UPI','Bank Transfer','Card','Online','Other'].includes(b.method)?b.method:'Cash',transactionId:cleanText(b.transactionId,120),status:['Paid','Pending','Failed','Refunded'].includes(b.status)?b.status:'Paid',paidAt:b.paidAt?new Date(b.paidAt):new Date(),note:cleanText(b.note,500)});res.status(201).json(await row.populate('student','name phone course'))}catch(e){res.status(400).json({message:e.message})}});
app.delete('/api/admin/fees/:id',requireAdmin,async(req,res)=>{try{if(!validId(req.params.id))return res.status(400).json({message:'Invalid payment ID'});await FeePayment.findByIdAndDelete(req.params.id);res.json({success:true})}catch(e){res.status(400).json({message:e.message})}});
app.get('/api/admin/payment-report',requireAdmin,async(req,res)=>{try{const rows=await FeePayment.find({method:{$in:['UPI','Bank Transfer','Card','Online']}}).populate('student','name phone course').sort({paidAt:-1}).lean();const summary=await FeePayment.aggregate([{$match:{method:{$in:['UPI','Bank Transfer','Card','Online']}}},{$group:{_id:'$status',amount:{$sum:'$amount'},count:{$sum:1}}}]);res.json({rows,summary})}catch(e){res.status(500).json({message:e.message})}});

// Attendance
app.get('/api/admin/attendance',requireAdmin,async(req,res)=>{try{const date=cleanText(req.query.date,10);const filter=date?{date}:{};const rows=await Attendance.find(filter).populate('student','name phone course').sort({date:-1,createdAt:-1}).lean();res.json(rows)}catch(e){res.status(500).json({message:e.message})}});
app.post('/api/admin/attendance',requireAdmin,async(req,res)=>{try{const b=req.body||{};if(!validId(b.student)||!/^\d{4}-\d{2}-\d{2}$/.test(String(b.date||''))||!['Present','Absent','Late','Leave'].includes(b.status))return res.status(400).json({message:'Select student, valid date and attendance status.'});const row=await Attendance.findOneAndUpdate({student:b.student,date:b.date},{$set:{status:b.status,remarks:cleanText(b.remarks,300)}},{upsert:true,new:true,runValidators:true,setDefaultsOnInsert:true});res.json(await row.populate('student','name phone course'))}catch(e){res.status(400).json({message:e.code===11000?'Attendance already exists.':e.message})}});
app.delete('/api/admin/attendance/:id',requireAdmin,async(req,res)=>{try{if(!validId(req.params.id))return res.status(400).json({message:'Invalid attendance ID'});await Attendance.findByIdAndDelete(req.params.id);res.json({success:true})}catch(e){res.status(400).json({message:e.message})}});

app.get('/health',(req,res)=>res.json({ok:true}));
const PORT=process.env.PORT||3000;

// Start accepting requests only after MongoDB is reachable. This prevents
// Mongoose from silently buffering notice writes while the database is offline.
async function startServer(){
  if(!MONGODB_URI){
    console.error('Startup blocked: MONGODB_URI is missing. Add the MongoDB Atlas connection string in Render Environment.');
    process.exit(1);
  }
  try {
    await mongoose.connect(MONGODB_URI, {
      serverSelectionTimeoutMS: 15000,
      connectTimeoutMS: 15000
    });
    console.log(`MongoDB connected: ${mongoose.connection.name}`);
    app.listen(PORT,()=>console.log(`ECE website running on ${PORT}`));
  } catch(error) {
    console.error('MongoDB connection failed. Check MONGODB_URI, Atlas database user/password, and Atlas Network Access allowlist.');
    console.error(error.message);
    process.exit(1);
  }
}
startServer();
