const express=require('express');
const http=require('http');
const {Server}=require('socket.io');
const {Pool}=require('pg');
const bcrypt=require('bcryptjs');
const jwt=require('jsonwebtoken');
const path=require('path');
const crypto=require('crypto');
const app=express(), server=http.createServer(app), io=new Server(server);
const PORT=process.env.PORT||10000;
const pool=new Pool({connectionString:process.env.DATABASE_URL,ssl:process.env.DATABASE_URL?{rejectUnauthorized:false}:false});
const JWT_SECRET=process.env.JWT_SECRET||'dev-only-change-this-secret';
app.use(express.json({limit:'1mb'}));
app.use(express.static(path.join(__dirname,'public')));
async function init(){
 await pool.query(`CREATE TABLE IF NOT EXISTS players(
 id BIGSERIAL PRIMARY KEY, username VARCHAR(24) UNIQUE NOT NULL, email VARCHAR(160) UNIQUE NOT NULL,
 password_hash TEXT NOT NULL, role VARCHAR(12) NOT NULL DEFAULT 'player', balance BIGINT NOT NULL DEFAULT 50000000,
 bank_balance BIGINT NOT NULL DEFAULT 0, diamonds INT NOT NULL DEFAULT 20, locked BOOLEAN NOT NULL DEFAULT FALSE,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
 await pool.query(`CREATE TABLE IF NOT EXISTS properties(
 id BIGSERIAL PRIMARY KEY, owner_id BIGINT REFERENCES players(id) ON DELETE CASCADE,
 plot INT NOT NULL, kind VARCHAR(24) NOT NULL, level INT NOT NULL DEFAULT 1,
 UNIQUE(owner_id,plot))`);
 await pool.query(`CREATE TABLE IF NOT EXISTS notices(id BIGSERIAL PRIMARY KEY,message TEXT NOT NULL,created_at TIMESTAMPTZ DEFAULT NOW())`);
 await pool.query(`CREATE TABLE IF NOT EXISTS chat_messages(id BIGSERIAL PRIMARY KEY,username TEXT NOT NULL,message TEXT NOT NULL,created_at TIMESTAMPTZ DEFAULT NOW())`);
 await pool.query(`CREATE TABLE IF NOT EXISTS baucua_wallets(player_id BIGINT PRIMARY KEY REFERENCES players(id) ON DELETE CASCADE,balance BIGINT NOT NULL DEFAULT 1000 CHECK(balance>=0),updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
 await pool.query(`CREATE TABLE IF NOT EXISTS baucua_rounds(id BIGSERIAL PRIMARY KEY,player_id BIGINT NOT NULL REFERENCES players(id) ON DELETE CASCADE,bets JSONB NOT NULL,dice JSONB NOT NULL,stake BIGINT NOT NULL,payout BIGINT NOT NULL,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
}
function tokenFor(p){return jwt.sign({id:p.id,username:p.username,role:p.role},JWT_SECRET,{expiresIn:'7d'});}
async function auth(req,res,next){try{const h=req.headers.authorization||'';const t=h.startsWith('Bearer ')?h.slice(7):'';const d=jwt.verify(t,JWT_SECRET);const q=await pool.query('SELECT id,username,email,role,balance,bank_balance,diamonds,locked FROM players WHERE id=$1',[d.id]);if(!q.rowCount||q.rows[0].locked)return res.status(401).json({error:'Tài khoản không tồn tại hoặc đã bị khóa'});req.user=q.rows[0];next();}catch(e){res.status(401).json({error:'Vui lòng đăng nhập lại'});}}
const owner=(req,res,next)=>req.user.role==='owner'?next():res.status(403).json({error:'Chỉ Owner mới có quyền này'});
app.get('/health',(_,res)=>res.json({ok:true,service:'Tycoonverse',time:new Date().toISOString()}));
app.post('/api/register',async(req,res)=>{
 let client;
 try{
  let {username,email,password}=req.body||{};
  username=String(username||'').trim();
  email=String(email||'').trim().toLowerCase();
  if(!/^[a-zA-Z0-9_]{3,24}$/.test(username))return res.status(400).json({error:'Tên tài khoản phải từ 3-24 ký tự, chỉ gồm chữ không dấu, số và dấu _'});
  if(!/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(email))return res.status(400).json({error:'Email không hợp lệ'});
  if(typeof password!=='string'||password.length<8||password.length>72)return res.status(400).json({error:'Mật khẩu phải từ 8 đến 72 ký tự'});
  await pool.query('SELECT 1');
  client=await pool.connect();
  await client.query('BEGIN');
  const count=await client.query('SELECT COUNT(*)::int AS n FROM players');
  const role=count.rows[0].n===0?'owner':'player';
  const hash=await bcrypt.hash(password,12);
  const q=await client.query('INSERT INTO players(username,email,password_hash,role) VALUES($1,$2,$3,$4) RETURNING id,username,email,role,balance::text AS balance,bank_balance::text AS bank_balance,diamonds,locked',[username,email,hash,role]);
  await client.query('INSERT INTO baucua_wallets(player_id) VALUES($1) ON CONFLICT(player_id) DO NOTHING',[q.rows[0].id]);
  await client.query('COMMIT');
  const p=q.rows[0];
  return res.status(201).json({token:tokenFor(p),user:p,firstOwner:role==='owner'});
 }catch(e){
  if(client){try{await client.query('ROLLBACK')}catch(_){}}
  console.error('REGISTER_ERROR',e.code||'NO_CODE',e.message);
  if(e.code==='23505')return res.status(409).json({error:'Tên tài khoản hoặc email đã được sử dụng. Hãy chọn thông tin khác.'});
  if(e.code==='42P01')return res.status(503).json({error:'Cơ sở dữ liệu chưa được khởi tạo. Vui lòng thử lại sau ít phút.'});
  if(e.code==='ECONNREFUSED'||e.code==='ETIMEDOUT'||e.code==='ENOTFOUND'||e.code==='28P01'||e.code==='3D000')return res.status(503).json({error:'Máy chủ chưa kết nối được cơ sở dữ liệu. Owner cần kiểm tra DATABASE_URL trên Render.'});
  return res.status(500).json({error:'Tạo tài khoản thất bại do lỗi máy chủ. Mã lỗi: '+(e.code||'UNKNOWN')});
 }finally{if(client)client.release();}
});
app.post('/api/login',async(req,res)=>{try{const {identity,password}=req.body||{};const q=await pool.query('SELECT * FROM players WHERE LOWER(email)=LOWER($1) OR LOWER(username)=LOWER($1)',[String(identity||'')]);if(!q.rowCount||!(await bcrypt.compare(String(password||''),q.rows[0].password_hash)))return res.status(401).json({error:'Sai tài khoản hoặc mật khẩu'});const p=q.rows[0];if(p.locked)return res.status(403).json({error:'Tài khoản đã bị khóa. Liên hệ Owner.'});res.json({token:tokenFor(p),user:{id:p.id,username:p.username,email:p.email,role:p.role,balance:p.balance,bank_balance:p.bank_balance,diamonds:p.diamonds,locked:p.locked}});}catch(e){console.error(e);res.status(500).json({error:'Lỗi đăng nhập'});}});
app.get('/api/me',auth,async(req,res)=>res.json({user:req.user}));
app.get('/api/state',auth,async(req,res)=>{try{const [props,players,notices]=await Promise.all([pool.query('SELECT p.id,p.plot,p.kind,p.level,u.username FROM properties p JOIN players u ON u.id=p.owner_id ORDER BY p.plot'),pool.query('SELECT username,role FROM players WHERE locked=false ORDER BY username LIMIT 40'),pool.query('SELECT message,created_at FROM notices ORDER BY id DESC LIMIT 8')]);res.json({properties:props.rows,online:players.rows,notices:notices.rows});}catch(e){res.status(500).json({error:'Không tải được thành phố'});}});
app.post('/api/build',auth,async(req,res)=>{const {plot,kind}=req.body||{};const types={house:{cost:8000000},shop:{cost:18000000},tower:{cost:45000000},park:{cost:5000000},factory:{cost:30000000}};if(!Number.isInteger(plot)||plot<0||plot>35||!types[kind])return res.status(400).json({error:'Lô đất hoặc loại công trình không hợp lệ'});const c=await pool.connect();try{await c.query('BEGIN');const u=await c.query('SELECT balance FROM players WHERE id=$1 FOR UPDATE',[req.user.id]);if(Number(u.rows[0].balance)<types[kind].cost)throw Error('Không đủ tiền để xây công trình này');await c.query('INSERT INTO properties(owner_id,plot,kind) VALUES($1,$2,$3)',[req.user.id,plot,kind]);await c.query('UPDATE players SET balance=balance-$1 WHERE id=$2',[types[kind].cost,req.user.id]);await c.query('COMMIT');const me=await pool.query('SELECT id,username,email,role,balance,bank_balance,diamonds,locked FROM players WHERE id=$1',[req.user.id]);io.emit('city:update');res.json({user:me.rows[0]});}catch(e){await c.query('ROLLBACK');res.status(400).json({error:e.code==='23505'?'Lô đất này đã có người xây dựng':e.message});}finally{c.release();}});
app.post('/api/bank',auth,async(req,res)=>{const {action,amount}=req.body||{};const n=Math.floor(Number(amount));if(!Number.isSafeInteger(n)||n<100000||n>1000000000)return res.status(400).json({error:'Số tiền từ 100.000 đến 1 tỷ VND'});const field=action==='deposit'?'balance':action==='withdraw'?'bank_balance':null;if(!field)return res.status(400).json({error:'Giao dịch không hợp lệ'});try{const c=await pool.connect();try{await c.query('BEGIN');const q=await c.query('SELECT balance,bank_balance FROM players WHERE id=$1 FOR UPDATE',[req.user.id]);const src=Number(q.rows[0][field]);if(src<n)throw Error('Số dư không đủ');const dest=field==='balance'?'bank_balance':'balance';await c.query('UPDATE players SET '+field+'='+field+'-$1,'+dest+'='+dest+'+$1 WHERE id=$2',[n,req.user.id]);await c.query('COMMIT');}catch(e){await c.query('ROLLBACK');throw e;}finally{c.release();}const me=await pool.query('SELECT id,username,email,role,balance,bank_balance,diamonds,locked FROM players WHERE id=$1',[req.user.id]);res.json({user:me.rows[0]});}catch(e){res.status(400).json({error:e.message});}});
app.post('/api/upgrade',auth,async(req,res)=>{const {propertyId}=req.body||{};const c=await pool.connect();try{await c.query('BEGIN');const p=await c.query('SELECT * FROM properties WHERE id=$1 AND owner_id=$2 FOR UPDATE',[propertyId,req.user.id]);if(!p.rowCount)throw Error('Không tìm thấy công trình của bạn');const cost=p.rows[0].level*12000000;const u=await c.query('SELECT balance FROM players WHERE id=$1 FOR UPDATE',[req.user.id]);if(Number(u.rows[0].balance)<cost)throw Error('Không đủ tiền nâng cấp');await c.query('UPDATE players SET balance=balance-$1 WHERE id=$2',[cost,req.user.id]);await c.query('UPDATE properties SET level=level+1 WHERE id=$1',[propertyId]);await c.query('COMMIT');const me=await pool.query('SELECT id,username,email,role,balance,bank_balance,diamonds,locked FROM players WHERE id=$1',[req.user.id]);io.emit('city:update');res.json({user:me.rows[0]});}catch(e){await c.query('ROLLBACK');res.status(400).json({error:e.message});}finally{c.release();}});
const BAU_CUA=['nai','bau','ga','ca','cua','tom'];
app.get('/api/baucua/state',auth,async(req,res)=>{try{await pool.query('INSERT INTO baucua_wallets(player_id) VALUES($1) ON CONFLICT(player_id) DO NOTHING',[req.user.id]);const [w,h]=await Promise.all([pool.query('SELECT balance::text AS balance FROM baucua_wallets WHERE player_id=$1',[req.user.id]),pool.query('SELECT bets,dice,stake::text AS stake,payout::text AS payout,created_at FROM baucua_rounds WHERE player_id=$1 ORDER BY id DESC LIMIT 8',[req.user.id])]);res.json({balance:w.rows[0].balance,history:h.rows});}catch(e){console.error('BAUCUA_STATE_ERROR',e);res.status(500).json({error:'Không tải được khu Bầu Cua'});}});
app.post('/api/baucua/play',auth,async(req,res)=>{const bets=req.body?.bets||{};const clean={};let stake=0;for(const [k,v] of Object.entries(bets)){if(!BAU_CUA.includes(k))return res.status(400).json({error:'Cửa cược không hợp lệ'});const n=Number(v);if(!Number.isSafeInteger(n)||n<0||n>5000)return res.status(400).json({error:'Mỗi cửa cược phải từ 0 đến 5.000 xu'});if(n>0){clean[k]=n;stake+=n;}}if(!stake||stake>5000)return res.status(400).json({error:'Hãy đặt cược tổng từ 1 đến 5.000 xu'});const dice=Array.from({length:3},()=>BAU_CUA[crypto.randomInt(BAU_CUA.length)]);const payout=Object.entries(clean).reduce((sum,[animal,amount])=>sum+amount*dice.filter(x=>x===animal).length,0);const c=await pool.connect();try{await c.query('BEGIN');await c.query('INSERT INTO baucua_wallets(player_id) VALUES($1) ON CONFLICT(player_id) DO NOTHING',[req.user.id]);const w=await c.query('SELECT balance FROM baucua_wallets WHERE player_id=$1 FOR UPDATE',[req.user.id]);if(BigInt(w.rows[0].balance)<BigInt(stake))throw Error('Bạn không đủ xu vui chơi');await c.query('UPDATE baucua_wallets SET balance=balance-$1+$2,updated_at=NOW() WHERE player_id=$3',[stake,payout,req.user.id]);await c.query('INSERT INTO baucua_rounds(player_id,bets,dice,stake,payout) VALUES($1,$2::jsonb,$3::jsonb,$4,$5)',[req.user.id,JSON.stringify(clean),JSON.stringify(dice),stake,payout]);const fresh=await c.query('SELECT balance::text AS balance FROM baucua_wallets WHERE player_id=$1',[req.user.id]);await c.query('COMMIT');res.json({balance:fresh.rows[0].balance,dice,bets:clean,stake,payout,net:payout-stake});}catch(e){await c.query('ROLLBACK');res.status(400).json({error:e.message||'Không thể chơi lúc này'});}finally{c.release();}});
app.get('/api/admin/players',auth,owner,async(req,res)=>{const q=await pool.query('SELECT id,username,email,role,balance,bank_balance,diamonds,locked,created_at FROM players ORDER BY id');res.json({players:q.rows});});
app.post('/api/admin/player',auth,owner,async(req,res)=>{const {id,action,amount,locked}=req.body||{};try{if(action==='money'){const n=Math.trunc(Number(amount));if(!Number.isSafeInteger(n)||Math.abs(n)>1000000000)throw Error('Số tiền điều chỉnh không hợp lệ');await pool.query('UPDATE players SET balance=GREATEST(0,balance+$1) WHERE id=$2',[n,id]);}else if(action==='lock'){await pool.query('UPDATE players SET locked=$1 WHERE id=$2 AND role<>\'owner\'',[!!locked,id]);}else throw Error('Lệnh không hợp lệ');res.json({ok:true});}catch(e){res.status(400).json({error:e.message});}});
app.post('/api/admin/owner-max-balance',auth,owner,async(req,res)=>{try{const max='9223372036854775807';const q=await pool.query('UPDATE players SET balance=$1::bigint WHERE id=$2 AND role=\'owner\' RETURNING id,username,email,role,balance::text AS balance,bank_balance::text AS bank_balance,diamonds,locked',[max,req.user.id]);if(!q.rowCount)return res.status(404).json({error:'Không tìm thấy tài khoản Owner'});res.json({user:q.rows[0]});}catch(e){console.error(e);res.status(500).json({error:'Không thể cập nhật số dư Owner'});}});
app.post('/api/admin/notice',auth,owner,async(req,res)=>{const message=String(req.body?.message||'').trim().slice(0,240);if(!message)return res.status(400).json({error:'Nội dung thông báo trống'});await pool.query('INSERT INTO notices(message) VALUES($1)',[message]);io.emit('notice:new',{message});res.json({ok:true});});
const sockets=new Map();
io.use(async(socket,next)=>{try{const d=jwt.verify(socket.handshake.auth?.token||'',JWT_SECRET);const q=await pool.query('SELECT username,locked FROM players WHERE id=$1',[d.id]);if(!q.rowCount||q.rows[0].locked)return next(new Error('unauthorized'));socket.user={id:d.id,username:q.rows[0].username};next();}catch(e){next(new Error('unauthorized'));}});
io.on('connection',async socket=>{sockets.set(socket.id,socket.user.username);io.emit('presence',{count:sockets.size});const recent=await pool.query('SELECT username,message,created_at FROM chat_messages ORDER BY id DESC LIMIT 30');socket.emit('chat:history',recent.rows.reverse());socket.on('chat:send',async raw=>{const message=String(raw||'').trim().slice(0,240);if(!message)return;try{await pool.query('INSERT INTO chat_messages(username,message) VALUES($1,$2)',[socket.user.username,message]);io.emit('chat:message',{username:socket.user.username,message,at:new Date().toISOString()});}catch(e){}});socket.on('disconnect',()=>{sockets.delete(socket.id);io.emit('presence',{count:sockets.size});});});
app.get('*',(req,res)=>res.sendFile(path.join(__dirname,'public','index.html')));
(async()=>{try{if(process.env.DATABASE_URL)await init();else console.warn('DATABASE_URL is not set; API will be unavailable until the database is linked.');server.listen(PORT,'0.0.0.0',()=>console.log('Tycoonverse listening on '+PORT));}catch(e){console.error('Database initialization failed',e);process.exit(1);}})();
