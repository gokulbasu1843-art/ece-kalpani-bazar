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
  notices:[{title:'Admissions Open for 2026-27',message:'Contact ECE Computer Center for course details and admission information.',date:'',active:true}],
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

// Public admission enquiries and Admin Panel admission records
const admissionSchema = new mongoose.Schema({
  name:{type:String,required:true,trim:true}, phone:{type:String,required:true,trim:true},
  email:{type:String,default:'',trim:true,lowercase:true}, guardian:{type:String,default:'',trim:true},
  course:{type:String,required:true,trim:true}, address:{type:String,default:''},
  totalFee:{type:Number,default:0,min:0}, status:{type:String,enum:['Enquiry','Admitted','Active','Completed','Cancelled'],default:'Enquiry'},
  admissionDate:{type:Date,default:Date.now}
},{timestamps:true});
const Admission = mongoose.models.Admission || mongoose.model('Admission',admissionSchema);
function cleanText(v,max=300){return String(v??'').trim().slice(0,max)}
function validId(id){return mongoose.isValidObjectId(id)}
app.post('/api/admissions',async(req,res)=>{
  try {
    const b=req.body||{};
    const name=cleanText(b.name,120), phone=cleanText(b.phone,30), course=cleanText(b.course,120);
    const email=cleanText(b.email,150).toLowerCase();
    if(!name||!phone||!course) return res.status(400).json({success:false,message:'Name, phone and course are required.'});
    if(email && !/^\S+@\S+\.\S+$/.test(email)) return res.status(400).json({success:false,message:'Enter a valid email address.'});
    const row=await Admission.create({name,phone,email,guardian:cleanText(b.guardian,120),course,address:cleanText(b.address,1000),status:'Enquiry'});
    res.status(201).json({success:true,id:row._id,message:'Admission enquiry submitted successfully.'});
  } catch(e){res.status(500).json({success:false,message:'Could not submit admission enquiry.'});}
});
app.get('/api/admin/admissions',requireAdmin,async(req,res)=>{try{res.json(await Admission.find().sort({createdAt:-1}).lean())}catch(e){res.status(500).json({message:e.message})}});
app.post('/api/admin/admissions',requireAdmin,async(req,res)=>{try{const b=req.body||{};if(!cleanText(b.name)||!cleanText(b.phone)||!cleanText(b.course))return res.status(400).json({message:'Name, phone and course are required.'});const row=await Admission.create({name:cleanText(b.name),phone:cleanText(b.phone,30),email:cleanText(b.email,150).toLowerCase(),guardian:cleanText(b.guardian),course:cleanText(b.course),address:cleanText(b.address,1000),totalFee:Math.max(0,Number(b.totalFee)||0),status:['Enquiry','Admitted','Active','Completed','Cancelled'].includes(b.status)?b.status:'Admitted',admissionDate:b.admissionDate?new Date(b.admissionDate):new Date()});res.status(201).json(row)}catch(e){res.status(400).json({message:e.message})}});
app.put('/api/admin/admissions/:id',requireAdmin,async(req,res)=>{try{if(!validId(req.params.id))return res.status(400).json({message:'Invalid admission ID'});const b=req.body||{};const update={};['name','phone','email','guardian','course','address','status'].forEach(k=>{if(b[k]!==undefined)update[k]=cleanText(b[k],k==='address'?1000:300)});if(b.totalFee!==undefined)update.totalFee=Math.max(0,Number(b.totalFee)||0);if(b.admissionDate)update.admissionDate=new Date(b.admissionDate);const row=await Admission.findByIdAndUpdate(req.params.id,update,{new:true,runValidators:true});if(!row)return res.status(404).json({message:'Admission not found'});res.json(row)}catch(e){res.status(400).json({message:e.message})}});
app.delete('/api/admin/admissions/:id',requireAdmin,async(req,res)=>{try{if(!validId(req.params.id))return res.status(400).json({message:'Invalid admission ID'});await Admission.findByIdAndDelete(req.params.id);await Promise.all([Fee.deleteMany({student:req.params.id}),Attendance.deleteMany({student:req.params.id})]);res.json({success:true})}catch(e){res.status(400).json({message:e.message})}});


// Fee ledger: records payments made against an institute admission.
const feeSchema = new mongoose.Schema({
  student:{type:mongoose.Schema.Types.ObjectId,ref:'Admission',required:true,index:true},
  amount:{type:Number,required:true,min:0},
  method:{type:String,enum:['Cash','UPI','Bank Transfer','Card','Online','Other'],default:'Cash'},
  status:{type:String,enum:['Paid','Pending','Failed','Refunded'],default:'Paid'},
  transactionId:{type:String,default:'',trim:true,maxlength:120},
  paidAt:{type:Date,default:Date.now},
  note:{type:String,default:'',maxlength:500}
},{timestamps:true});
const Fee = mongoose.models.Fee || mongoose.model('Fee',feeSchema);

// One attendance entry per admission and calendar date.
const attendanceSchema = new mongoose.Schema({
  student:{type:mongoose.Schema.Types.ObjectId,ref:'Admission',required:true},
  date:{type:String,required:true,match:/^\d{4}-\d{2}-\d{2}$/},
  status:{type:String,enum:['Present','Absent','Late','Leave'],required:true},
  remarks:{type:String,default:'',maxlength:500}
},{timestamps:true});
attendanceSchema.index({student:1,date:1},{unique:true});
const Attendance = mongoose.models.Attendance || mongoose.model('Attendance',attendanceSchema);

app.get('/api/admin/fees',requireAdmin,async(req,res)=>{
  try {
    const rows=await Fee.find().populate('student','name phone course').sort({paidAt:-1,createdAt:-1}).lean();
    res.json(rows);
  } catch(e){res.status(500).json({message:'Could not load fee records.'});}
});
app.post('/api/admin/fees',requireAdmin,async(req,res)=>{
  try {
    const b=req.body||{}, amount=Number(b.amount);
    if(!validId(b.student)||!Number.isFinite(amount)||amount<=0) return res.status(400).json({message:'Select a valid student and enter an amount greater than zero.'});
    const student=await Admission.findById(b.student);
    if(!student) return res.status(404).json({message:'Admission record not found.'});
    const methods=['Cash','UPI','Bank Transfer','Card','Online','Other'];
    const statuses=['Paid','Pending','Failed','Refunded'];
    const row=await Fee.create({
      student:student._id,amount,
      method:methods.includes(b.method)?b.method:'Cash',
      status:statuses.includes(b.status)?b.status:'Paid',
      transactionId:cleanText(b.transactionId,120),
      paidAt:b.paidAt&&!Number.isNaN(Date.parse(b.paidAt))?new Date(b.paidAt):new Date(),
      note:cleanText(b.note,500)
    });
    res.status(201).json(row);
  } catch(e){res.status(400).json({message:'Could not save fee record.'});}
});
app.delete('/api/admin/fees/:id',requireAdmin,async(req,res)=>{
  try {
    if(!validId(req.params.id)) return res.status(400).json({message:'Invalid fee record ID.'});
    const row=await Fee.findByIdAndDelete(req.params.id);
    if(!row) return res.status(404).json({message:'Fee record not found.'});
    res.json({success:true});
  } catch(e){res.status(400).json({message:'Could not delete fee record.'});}
});

app.get('/api/admin/attendance',requireAdmin,async(req,res)=>{
  try {
    const filter={};
    if(req.query.date){
      if(!/^\d{4}-\d{2}-\d{2}$/.test(String(req.query.date))) return res.status(400).json({message:'Date must use YYYY-MM-DD format.'});
      filter.date=String(req.query.date);
    }
    const rows=await Attendance.find(filter).populate('student','name phone course').sort({date:-1,createdAt:-1}).lean();
    res.json(rows);
  } catch(e){res.status(500).json({message:'Could not load attendance records.'});}
});
app.post('/api/admin/attendance',requireAdmin,async(req,res)=>{
  try {
    const b=req.body||{}, date=String(b.date||''), status=String(b.status||'');
    if(!validId(b.student)||!/^\\d{4}-\\d{2}-\\d{2}$/.test(date)||!['Present','Absent','Late','Leave'].includes(status))
      return res.status(400).json({message:'Select a student, valid date and attendance status.'});
    const student=await Admission.findById(b.student);
    if(!student) return res.status(404).json({message:'Admission record not found.'});
    const row=await Attendance.findOneAndUpdate(
      {student:student._id,date},
      {$set:{status,remarks:cleanText(b.remarks,500)}},
      {upsert:true,new:true,runValidators:true,setDefaultsOnInsert:true}
    );
    res.json(row);
  } catch(e){res.status(400).json({message:'Could not save attendance record.'});}
});
app.delete('/api/admin/attendance/:id',requireAdmin,async(req,res)=>{
  try {
    if(!validId(req.params.id)) return res.status(400).json({message:'Invalid attendance ID.'});
    const row=await Attendance.findByIdAndDelete(req.params.id);
    if(!row) return res.status(404).json({message:'Attendance record not found.'});
    res.json({success:true});
  } catch(e){res.status(400).json({message:'Could not delete attendance record.'});}
});

app.get('/api/admin/payment-report',requireAdmin,async(req,res)=>{
  try {
    const rows=await Fee.find({method:{$in:['UPI','Bank Transfer','Card','Online']}})
      .populate('student','name course').sort({paidAt:-1}).lean();
    const summary=await Fee.aggregate([
      {$match:{method:{$in:['UPI','Bank Transfer','Card','Online']}}},
      {$group:{_id:'$method',amount:{$sum:{$cond:[{$eq:['$status','Paid']},'$amount',0]}},count:{$sum:1}}},
      {$sort:{_id:1}}
    ]);
    res.json({rows,summary});
  } catch(e){res.status(500).json({message:'Could not load payment report.'});}
});

app.get('/health',(req,res)=>res.json({ok:true}));
const PORT=process.env.PORT||3000;
if(MONGODB_URI) mongoose.connect(MONGODB_URI).then(()=>console.log('MongoDB connected')).catch(e=>console.error('MongoDB connection failed:',e.message));
app.listen(PORT,()=>console.log(`ECE website running on ${PORT}`));
