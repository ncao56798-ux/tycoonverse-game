const express=require('express');
const http=require('http');
const {Server}=require('socket.io');
const crypto=require('crypto');
const app=express(),server=http.createServer(app),io=new Server(server,{cors:{origin:false}});
const PORT=process.env.PORT||10000;
app.disable('x-powered-by');
app.use((req,res,next)=>{res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('X-Frame-Options','DENY');res.setHeader('Referrer-Policy','strict-origin-when-cross-origin');next();});
app.use(express.static('public'));
app.get('/health',(req,res)=>res.json({ok:true,service:'the-gioi-bai',rooms:rooms.size,players:io.engine.clientsCount}));
const rooms=new Map();
function safeName(v){return String(v||'Khach').replace(/[<>]/g,'').trim().slice(0,18)||'Khach';}
function roomView(r){return {id:r.id,name:r.name,game:r.game,players:r.players.map(p=>({name:p.name,bot:p.bot})),max:r.max};}
function emitRoom(r){io.to(r.id).emit('roomUpdate',roomView(r));}
function leave(socket){const id=socket.data.room;if(!id)return;const r=rooms.get(id);if(r){r.players=r.players.filter(p=>p.id!==socket.id);socket.to(id).emit('systemMessage',safeName(socket.data.name)+' đã rời phòng.');if(!r.players.length)rooms.delete(id);else emitRoom(r);}socket.leave(id);socket.data.room=null;}
io.on('connection',socket=>{
 socket.on('identify',name=>{socket.data.name=safeName(name);socket.emit('identified',socket.data.name);});
 socket.on('createRoom',data=>{leave(socket);const id=crypto.randomBytes(3).toString('hex').toUpperCase();const r={id,name:String(data?.name||'Phòng bài').slice(0,28),game:String(data?.game||'Tiến lên miền Nam'),max:4,players:[]};rooms.set(id,r);r.players.push({id:socket.id,name:safeName(socket.data.name),bot:false});socket.data.room=id;socket.join(id);socket.emit('roomJoined',roomView(r));emitRoom(r);});
 socket.on('joinRoom',id=>{const r=rooms.get(String(id||'').toUpperCase());if(!r)return socket.emit('actionError','Không tìm thấy phòng.');if(r.players.length>=r.max)return socket.emit('actionError','Phòng đã đủ người.');leave(socket);r.players.push({id:socket.id,name:safeName(socket.data.name),bot:false});socket.data.room=r.id;socket.join(r.id);socket.emit('roomJoined',roomView(r));socket.to(r.id).emit('systemMessage',safeName(socket.data.name)+' đã vào phòng.');emitRoom(r);});
 socket.on('quickMatch',game=>{let r=[...rooms.values()].find(x=>x.game===game&&x.players.length<x.max);if(!r){socket.emit('actionError','Chưa có phòng phù hợp. Hãy tạo phòng mới.');return;}leave(socket);r.players.push({id:socket.id,name:safeName(socket.data.name),bot:false});socket.data.room=r.id;socket.join(r.id);socket.emit('roomJoined',roomView(r));emitRoom(r);});
 socket.on('chat',msg=>{const r=rooms.get(socket.data.room);if(!r)return;const text=String(msg||'').trim().slice(0,180);if(text)io.to(r.id).emit('chatMessage',{name:safeName(socket.data.name),text,at:Date.now()});});
 socket.on('gameAction',data=>{const r=rooms.get(socket.data.room);if(r)socket.to(r.id).emit('gameAction',{name:safeName(socket.data.name),data});});
 socket.on('leaveRoom',()=>leave(socket));
 socket.on('disconnect',()=>leave(socket));
});
server.listen(PORT,'0.0.0.0',()=>console.log('The Gioi Bai listening on '+PORT));