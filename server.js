const express = require("express");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 3000;
const db = new Database("practice-with-shiv.db");
db.pragma("journal_mode = WAL");

db.exec(`
CREATE TABLE IF NOT EXISTS admins (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS students (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  student_id TEXT UNIQUE NOT NULL,
  name TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  active_session TEXT,
  last_seen INTEGER DEFAULT 0,
  active INTEGER DEFAULT 1
);
CREATE TABLE IF NOT EXISTS exams (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  title TEXT NOT NULL,
  description TEXT DEFAULT '',
  duration_minutes INTEGER DEFAULT 30,
  published INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS questions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  exam_id INTEGER NOT NULL,
  question_text TEXT NOT NULL,
  option_a TEXT NOT NULL,
  option_b TEXT NOT NULL,
  option_c TEXT NOT NULL,
  option_d TEXT NOT NULL,
  correct_option TEXT NOT NULL,
  marks REAL DEFAULT 1,
  FOREIGN KEY(exam_id) REFERENCES exams(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS attempts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  student_id INTEGER NOT NULL,
  exam_id INTEGER NOT NULL,
  started_at INTEGER NOT NULL,
  submitted_at INTEGER,
  score REAL DEFAULT 0,
  total_marks REAL DEFAULT 0,
  FOREIGN KEY(student_id) REFERENCES students(id),
  FOREIGN KEY(exam_id) REFERENCES exams(id)
);
CREATE TABLE IF NOT EXISTS answers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  attempt_id INTEGER NOT NULL,
  question_id INTEGER NOT NULL,
  selected_option TEXT,
  FOREIGN KEY(attempt_id) REFERENCES attempts(id),
  FOREIGN KEY(question_id) REFERENCES questions(id)
);
`);

if (!db.prepare("SELECT id FROM admins LIMIT 1").get()) {
  const hash = bcrypt.hashSync("ChangeMe123!", 12);
  db.prepare("INSERT INTO admins (username,password_hash) VALUES (?,?)").run("admin", hash);
}

app.use(express.json());
app.use(express.urlencoded({extended:true}));
app.use(session({
  secret: process.env.SESSION_SECRET || "change-this-secret-in-production",
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: "lax", secure: false, maxAge: 1000*60*60*8 }
}));
app.use(express.static(__dirname));

function requireStudent(req,res,next){
  if(req.session.role !== "student") return res.status(401).json({error:"Student login required"});
  const s = db.prepare("SELECT * FROM students WHERE id=? AND active=1").get(req.session.userId);
  if(!s || s.active_session !== req.session.loginToken) return res.status(401).json({error:"This account is logged in somewhere else or the session expired."});
  db.prepare("UPDATE students SET last_seen=? WHERE id=?").run(Date.now(), s.id);
  next();
}
function requireAdmin(req,res,next){
  if(req.session.role !== "admin") return res.status(401).json({error:"Admin login required"});
  next();
}

app.post("/api/login/student",(req,res)=>{
  const {studentId,password}=req.body;
  const s=db.prepare("SELECT * FROM students WHERE student_id=? AND active=1").get(studentId);
  if(!s || !bcrypt.compareSync(password||"",s.password_hash)) return res.status(401).json({error:"Invalid ID or password"});
  const now=Date.now();
  if(s.active_session && now - (s.last_seen||0) < 30*60*1000) return res.status(409).json({error:"This ID is already logged in. Ask admin to force logout if needed."});
  const token=crypto.randomBytes(32).toString("hex");
  db.prepare("UPDATE students SET active_session=?,last_seen=? WHERE id=?").run(token,now,s.id);
  req.session.role="student"; req.session.userId=s.id; req.session.loginToken=token;
  res.json({ok:true,name:s.name});
});

app.post("/api/login/admin",(req,res)=>{
  const {username,password}=req.body;
  const a=db.prepare("SELECT * FROM admins WHERE username=?").get(username);
  if(!a || !bcrypt.compareSync(password||"",a.password_hash)) return res.status(401).json({error:"Invalid admin credentials"});
  req.session.role="admin"; req.session.userId=a.id;
  res.json({ok:true});
});

app.post("/api/logout",(req,res)=>{
  if(req.session.role==="student" && req.session.userId){
    db.prepare("UPDATE students SET active_session=NULL,last_seen=0 WHERE id=? AND active_session=?").run(req.session.userId,req.session.loginToken);
  }
  req.session.destroy(()=>res.json({ok:true}));
});

app.get("/api/me",(req,res)=>{
  if(req.session.role==="student"){
    const s=db.prepare("SELECT id,student_id,name FROM students WHERE id=? AND active=1").get(req.session.userId);
    if(!s || s.active_session!==req.session.loginToken) return res.json({loggedIn:false});
    return res.json({loggedIn:true,role:"student",student:s});
  }
  if(req.session.role==="admin") return res.json({loggedIn:true,role:"admin"});
  res.json({loggedIn:false});
});

app.get("/api/exams",requireStudent,(req,res)=>{
  const rows=db.prepare("SELECT id,title,description,duration_minutes FROM exams WHERE published=1 ORDER BY id DESC").all();
  res.json(rows);
});

app.post("/api/exams/:id/start",requireStudent,(req,res)=>{
  const exam=db.prepare("SELECT * FROM exams WHERE id=? AND published=1").get(req.params.id);
  if(!exam) return res.status(404).json({error:"Exam not found"});
  const existing=db.prepare("SELECT * FROM attempts WHERE student_id=? AND exam_id=? AND submitted_at IS NULL ORDER BY id DESC LIMIT 1").get(req.session.userId,exam.id);
  if(existing) return res.json({attemptId:existing.id,startedAt:existing.started_at});
  const qs=db.prepare("SELECT id,marks FROM questions WHERE exam_id=?").all(exam.id);
  if(!qs.length) return res.status(400).json({error:"This exam has no questions yet"});
  const total=qs.reduce((a,q)=>a+Number(q.marks||0),0);
  const info=db.prepare("INSERT INTO attempts(student_id,exam_id,started_at,total_marks) VALUES(?,?,?,?)").run(req.session.userId,exam.id,Date.now(),total);
  res.json({attemptId:info.lastInsertRowid,startedAt:Date.now()});
});

app.get("/api/attempt/:id",requireStudent,(req,res)=>{
  const a=db.prepare("SELECT a.*,e.title,e.duration_minutes FROM attempts a JOIN exams e ON e.id=a.exam_id WHERE a.id=? AND a.student_id=?").get(req.params.id,req.session.userId);
  if(!a) return res.status(404).json({error:"Attempt not found"});
  const qs=db.prepare("SELECT id,question_text,option_a,option_b,option_c,option_d,marks FROM questions WHERE exam_id=? ORDER BY id").all(a.exam_id);
  res.json({attempt:a,questions:qs});
});

app.post("/api/attempt/:id/submit",requireStudent,(req,res)=>{
  const a=db.prepare("SELECT * FROM attempts WHERE id=? AND student_id=? AND submitted_at IS NULL").get(req.params.id,req.session.userId);
  if(!a) return res.status(400).json({error:"Attempt is already submitted or invalid"});
  const exam=db.prepare("SELECT * FROM exams WHERE id=?").get(a.exam_id);
  const deadline=a.started_at + exam.duration_minutes*60*1000;
  const answers=req.body.answers || {};
  const qs=db.prepare("SELECT * FROM questions WHERE exam_id=?").all(a.exam_id);
  let score=0;
  const insert=db.prepare("INSERT INTO answers(attempt_id,question_id,selected_option) VALUES(?,?,?)");
  const tx=db.transaction(()=>{
    for(const q of qs){
      const selected=answers[String(q.id)] || null;
      if(selected===q.correct_option) score += Number(q.marks||0);
      insert.run(a.id,q.id,selected);
    }
    db.prepare("UPDATE attempts SET submitted_at=?,score=? WHERE id=?").run(Date.now(),score,a.id);
  });
  tx();
  res.json({score,totalMarks:a.total_marks,submittedAt:Date.now(),autoSubmitted:Date.now()>deadline});
});

app.get("/api/results",requireStudent,(req,res)=>{
  const rows=db.prepare(`
    SELECT a.id,e.title,a.score,a.total_marks,a.submitted_at
    FROM attempts a JOIN exams e ON e.id=a.exam_id
    WHERE a.student_id=? AND a.submitted_at IS NOT NULL ORDER BY a.submitted_at DESC
  `).all(req.session.userId);
  res.json(rows);
});

/* Admin */
app.get("/api/admin/dashboard",requireAdmin,(req,res)=>{
  res.json({
    students: db.prepare("SELECT COUNT(*) c FROM students").get().c,
    exams: db.prepare("SELECT COUNT(*) c FROM exams").get().c,
    published: db.prepare("SELECT COUNT(*) c FROM exams WHERE published=1").get().c,
    attempts: db.prepare("SELECT COUNT(*) c FROM attempts WHERE submitted_at IS NOT NULL").get().c
  });
});
app.get("/api/admin/students",requireAdmin,(req,res)=>{
  res.json(db.prepare("SELECT id,student_id,name,active,active_session,last_seen FROM students ORDER BY id DESC").all().map(x=>({...x,active_session:!!x.active_session})));
});
app.post("/api/admin/students",requireAdmin,(req,res)=>{
  const {studentId,name,password}=req.body;
  if(!studentId||!name||!password) return res.status(400).json({error:"ID, name and password are required"});
  try{
    const hash=bcrypt.hashSync(password,12);
    const info=db.prepare("INSERT INTO students(student_id,name,password_hash) VALUES(?,?,?)").run(studentId,name,hash);
    res.json({id:info.lastInsertRowid});
  }catch(e){res.status(400).json({error:"Student ID already exists"});}
});
app.post("/api/admin/students/:id/force-logout",requireAdmin,(req,res)=>{
  db.prepare("UPDATE students SET active_session=NULL,last_seen=0 WHERE id=?").run(req.params.id);
  res.json({ok:true});
});
app.post("/api/admin/students/:id/toggle",requireAdmin,(req,res)=>{
  db.prepare("UPDATE students SET active=CASE active WHEN 1 THEN 0 ELSE 1 END,active_session=NULL WHERE id=?").run(req.params.id);
  res.json({ok:true});
});
app.get("/api/admin/exams",requireAdmin,(req,res)=>{
  res.json(db.prepare("SELECT e.*,COUNT(q.id) question_count FROM exams e LEFT JOIN questions q ON q.exam_id=e.id GROUP BY e.id ORDER BY e.id DESC").all());
});
app.post("/api/admin/exams",requireAdmin,(req,res)=>{
  const {title,description,duration}=req.body;
  if(!title) return res.status(400).json({error:"Title required"});
  const info=db.prepare("INSERT INTO exams(title,description,duration_minutes) VALUES(?,?,?)").run(title,description||"",Number(duration)||30);
  res.json({id:info.lastInsertRowid});
});
app.post("/api/admin/exams/:id/publish",requireAdmin,(req,res)=>{
  db.prepare("UPDATE exams SET published=CASE published WHEN 1 THEN 0 ELSE 1 END WHERE id=?").run(req.params.id);
  res.json({ok:true});
});
app.post("/api/admin/exams/:id/questions",requireAdmin,(req,res)=>{
  const {question,a,b,c,d,correct,marks}=req.body;
  if(!question||!a||!b||!c||!d||!["A","B","C","D"].includes(correct)) return res.status(400).json({error:"Complete question data required"});
  const info=db.prepare(`
    INSERT INTO questions(exam_id,question_text,option_a,option_b,option_c,option_d,correct_option,marks)
    VALUES(?,?,?,?,?,?,?,?)
  `).run(req.params.id,question,a,b,c,d,correct,Number(marks)||1);
  res.json({id:info.lastInsertRowid});
});
app.get("/api/admin/results",requireAdmin,(req,res)=>{
  res.json(db.prepare(`
    SELECT s.student_id,s.name,e.title,a.score,a.total_marks,a.submitted_at
    FROM attempts a JOIN students s ON s.id=a.student_id JOIN exams e ON e.id=a.exam_id
    WHERE a.submitted_at IS NOT NULL ORDER BY a.submitted_at DESC
  `).all());
});

app.listen(PORT,()=>console.log(`Practice With Shiv running at http://localhost:${PORT}`));
