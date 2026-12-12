/* ============================================================
   AI Agent Web GUI - 多窗格 + 侧边栏 + 文件浏览
   ============================================================ */
(function() {
    'use strict';

    var currentSession = CURRENT_SESSION;
    var isProcessing = false;
    var abortController = null;
    var inputHistory = [];
    var historyIndex = -1;
    var messageCount = 0;
    var sessionList = SESSIONS || [];
    var sidebarVisible = false;
    var _parallelPollTimer = null;
    var _parallelGroupId = null;
    var _parallelTaskStates = {};

    // DOM
    var msgContainer = document.getElementById('messages-container');
    var logContainer = document.getElementById('log-container');
    var skillContainer = document.getElementById('skill-container');
    var filenetContainer = document.getElementById('filenet-container');
    var loadingIndicator = document.getElementById('loading-indicator');
    var input = document.getElementById('message-input');
    var sendBtn = document.getElementById('send-btn');
    var cancelBtn = document.getElementById('cancel-btn');
    var statusMsgCount = document.getElementById('s-status-msg');
    var statusTokens = document.getElementById('s-status-tokens');
    var currentSessionLabel = document.getElementById('current-session');
    var connectionStatus = document.getElementById('connection-status');
    var sessionSelect = document.getElementById('session-select');
    var statusbarLeft = document.getElementById('statusbar-left');
    var sidebar = document.getElementById('sidebar');
    var toggleBtn = document.getElementById('sidebar-toggle');
    var fileTree = document.getElementById('file-tree');
    var filePathInput = document.getElementById('file-path-input');

    // ============================================================
    // 常量
    // ============================================================
    var TEXT_EXTENSIONS = ['txt','py','js','html','css','json','xml','md','yml','yaml','ini','cfg','conf','env','sh','bat','ps1','sql','php','java','c','cpp','h','hpp','rb','go','rs','ts','vue','jsx','tsx','dockerfile','makefile','gitignore','log','csv','toml','lock','gradle','kt','swift','scala','lua','pl','pm','t','r','m','mm'];

    // ============================================================
    // 工具
    // ============================================================
    function esc(t) { var d=document.createElement('div'); d.textContent=t; return d.innerHTML; }
    function now() { return new Date().toLocaleTimeString('zh-CN',{hour:'2-digit',minute:'2-digit',second:'2-digit'}); }
    function scrollBot(el) { requestAnimationFrame(function(){if(el)el.scrollTop=el.scrollHeight;}); }

    function setProcessing(p) {
        isProcessing=p; sendBtn.disabled=p;
        sendBtn.style.display=p?'none':'inline-block';
        cancelBtn.style.display=p?'inline-block':'none';
        if(connectionStatus){connectionStatus.className=p?'status-dot status-busy':'status-dot status-online';connectionStatus.textContent=p?'处理中...':'已连接';}
        if(statusbarLeft)statusbarLeft.textContent=p?'⏳ AI 思考中...':'就绪 | Ctrl+Enter 发送 | ↑↓ 历史 | Esc 取消';
    }

    // ── 等同于 toggleLoading，控制加载指示器 ──
    function toggleLoading(show) {
        if(loadingIndicator) loadingIndicator.style.display = show ? 'flex' : 'none';
    }

    // ============================================================
    // 侧边栏
    // ============================================================
    window.toggleSidebar = function() {
        sidebarVisible = !sidebarVisible;
        if(sidebarVisible) {
            sidebar.classList.remove('sidebar-hidden');
            toggleBtn.style.left = '268px';
        } else {
            sidebar.classList.add('sidebar-hidden');
            toggleBtn.style.left = '8px';
        }
    };

    window.toggleSect = function(id) {
        var el = document.getElementById(id);
        var hdr = el && el.parentElement && el.parentElement.querySelector('.ss-header');
        if(el){el.classList.toggle('collapsed');if(hdr)hdr.classList.toggle('collapsed');}
    };

    // ============================================================
    // Markdown 渲染
    // ============================================================
    function md(html) {
        html = esc(html);
        html = html.replace(/```(\w*)\n([\s\S]*?)```/g,function(_,l,c){return'<pre><code>'+c.trim()+'</code></pre>';});
        html = html.replace(/`([^`]+?)`/g,'<code>$1</code>');
        html = html.replace(/^### (.+)$/gm,'<h3>$1</h3>').replace(/^## (.+)$/gm,'<h2>$1</h2>').replace(/^# (.+)$/gm,'<h1>$1</h1>');
        html = html.replace(/^(?:[-*_]){3,}\s*$/gm,'<hr>');
        html = html.replace(/^>\s?(.*)$/gm,'<blockquote>$1</blockquote>');
        html = html.replace(/^[\-\*\+]\s+(.+)$/gm,'<li>$1</li>');
        html = html.replace(/(<li>.*<\/li>\n?)+/g,'<ul>$&</ul>');
        html = html.replace(/^\d+[\.\)]\s+(.+)$/gm,'<li>$1</li>');
        html = html.replace(/(?:<li>.*<\/li>\n?)+/g,function(m){return m.indexOf('<ol>')>-1?m:'<ol>'+m+'</ol>';});
        html = html.replace(/\*\*(.+?)\*\*/g,'<strong>$1</strong>');
        html = html.replace(/(?<!\*)\*([^*\n]+?)\*(?!\*)/g,'<em>$1</em>');
        html = html.replace(/(?<!_)_([^_\n]+?)_(?!_)/g,'<em>$1</em>');
        html = html.replace(/\[([^\]]+)\]\(([^\)]+)\)/g,'<a href="$2" target="_blank" rel="noopener">$1</a>');
        html = html.replace(/\n\n/g,'</p><p>').replace(/\n/g,'<br>');
        return '<p>'+html+'</p>';
    }

    // ============================================================
    // 窗格操作
    // ============================================================
    function addMessage(role, content, extra) {
        extra = extra||{};
        var d = document.createElement('div'); d.className='message';
        var avatar='🤖',author='AI Agent',cls='ai-msg';
        if(role==='user'){avatar='👤';author=USER;cls='user-msg';}
        else if(role==='system'){avatar='⚙️';author='系统';cls='system-msg';}
        d.classList.add(cls);
        var a=document.createElement('div');a.className='msg-avatar';a.textContent=avatar;d.appendChild(a);
        var c=document.createElement('div');c.className='msg-content';
        var h=document.createElement('div');h.className='msg-header';
        var s=document.createElement('span');s.className='msg-author';s.textContent=author;h.appendChild(s);
        var t=document.createElement('span');t.className='msg-time';t.textContent=now();h.appendChild(t);c.appendChild(h);
        var b=document.createElement('div');b.className='msg-body';
        if(role==='tool_call'&&extra.toolName){
            var ib=document.createElement('div');ib.className='tool-info-box';
            ib.innerHTML='<span class="tool-name">🔧 '+esc(extra.toolName)+'</span>'+(extra.args?' <span class="tool-args">'+esc(JSON.stringify(extra.args))+'</span>':'');
            b.appendChild(ib);
        }else if(role==='tool_result'&&extra.toolName){
            var il=document.createElement('div');il.className=extra.success?'tool-success':'tool-fail';
            il.textContent=(extra.success?'✅ ':'❌ ')+extra.toolName+': '+(content||'');b.appendChild(il);
        }else{b.innerHTML=md(content||'');}
        c.appendChild(b);d.appendChild(c);
        if(role==='stream'){d.id='stream-msg';b.classList.add('stream-content');var cu=document.createElement('span');cu.className='stream-cursor';b.appendChild(cu);}
        msgContainer.appendChild(d);messageCount++;
        if(statusMsgCount)statusMsgCount.textContent=messageCount;
        scrollBot(msgContainer.parentElement||msgContainer);return d;
    }

    function appendStreamContent(text) {
        var d=document.getElementById('stream-msg');
        if(!d){d=addMessage('stream','',{});d.id='stream-msg';}
        var b=d.querySelector('.msg-body');
        if(b){var cu=b.querySelector('.stream-cursor');if(cu)cu.remove();if(!d._buf)d._buf='';d._buf+=text;b.innerHTML=md(d._buf)+'<span class="stream-cursor">▊</span>';scrollBot(msgContainer.parentElement||msgContainer);}
    }

    function finalizeStream(){
        var d=document.getElementById('stream-msg');
        if(d){var b=d.querySelector('.msg-body');if(b){var cu=b.querySelector('.stream-cursor');if(cu)cu.remove();if(d._buf)b.innerHTML=md(d._buf);}d.id='';var av=d.querySelector('.msg-avatar');if(av)av.textContent='🤖';var au=d.querySelector('.msg-author');if(au)au.textContent='AI Agent';}
    }

    function addLog(level,msg){
        if(!logContainer)return;
        var d=document.createElement('div');d.className='log-entry';
        d.innerHTML='<span class="log-time">['+now()+']</span><span class="log-level-'+level+'">['+level+']</span> <span class="log-msg">'+esc(msg)+'</span>';
        logContainer.appendChild(d);scrollBot(logContainer);
    }

    function addSkillCall(name,args,status,summary){
        if(!skillContainer)return;
        // 如果是更新状态（ok/fail），尝试更新最后一个 matching running 条目
        if(status==='ok'||status==='fail'){
            var items=skillContainer.querySelectorAll('.skill-call');
            for(var i=items.length-1;i>=0;i--){
                var scName=items[i].querySelector('.sc-name');
                if(scName&&scName.textContent===('🔧 '+name)){
                    var scStatus=items[i].querySelector('.sc-status');
                    if(scStatus&&scStatus.classList.contains('sc-running')){
                        // 更新现有条目
                        var st=status==='ok'?'✅ 成功':'❌ 失败';
                        var sc=status==='ok'?'sc-ok':'sc-fail';
                        scStatus.textContent=st;scStatus.className='sc-status '+sc;
                        if(summary){
                            var sumDiv=items[i].querySelector('.sc-summary');
                            if(!sumDiv){sumDiv=document.createElement('div');sumDiv.className='sc-summary';items[i].appendChild(sumDiv);}
                            sumDiv.textContent=esc(summary);
                        }
                        // parallel_task 完成时停止轮询
                        if(name==='parallel_task'){stopParallelPoll();}
                        return;
                    }
                }
            }
        }
        // 新建条目
        var d=document.createElement('div');d.className='skill-call';
        var st='',sc='';
        if(status==='running'){st='⏳ 执行中';sc='sc-running';}
        else if(status==='ok'){st='✅ 成功';sc='sc-ok';}
        else if(status==='fail'){st='❌ 失败';sc='sc-fail';}
        var h='<div class="sc-header"><span class="sc-name">🔧 '+esc(name)+'</span><span class="sc-status '+sc+'">'+st+'</span></div>';
        if(args)h+='<div class="sc-args">'+esc(JSON.stringify(args))+'</div>';
        if(summary)h+='<div class="sc-summary">'+esc(summary)+'</div>';
        d.innerHTML=h;skillContainer.appendChild(d);
        // parallel_task 启动进度追踪
        if(name==='parallel_task'&&status==='running'){
            var progDiv=document.createElement('div');progDiv.className='parallel-progress';
            progDiv.innerHTML='<div class="pp-header"><span>正在初始化...</span></div>';
            d.appendChild(progDiv);
            // 隐藏原始 args（太长）
            var argsDiv=d.querySelector('.sc-args');if(argsDiv)argsDiv.style.display='none';
            d._progressDiv=progDiv;
            startParallelPoll(progDiv);
        }
        scrollBot(skillContainer);
    }

    // ── 并行任务进度追踪 ──
    function startParallelPoll(progDiv){
        stopParallelPoll();
        _parallelTaskStates={};
        _parallelGroupId=null;
        // 先获取活跃 group_id
        fetch('/api/task_active_group').then(function(r){return r.json();}).then(function(d){
            if(d.active&&d.group_id){
                _parallelGroupId=d.group_id;
                pollParallelProgress(progDiv);
                _parallelPollTimer=setInterval(function(){pollParallelProgress(progDiv);},2000);
            }else{
                // group_id 还没注册，延迟重试
                setTimeout(function(){startParallelPoll(progDiv);},500);
            }
        }).catch(function(){});
    }
    function stopParallelPoll(){
        if(_parallelPollTimer){clearInterval(_parallelPollTimer);_parallelPollTimer=null;}
        _parallelGroupId=null;_parallelTaskStates={};
    }
    function pollParallelProgress(progDiv){
        if(!_parallelGroupId)return;
        fetch('/api/task_progress/'+_parallelGroupId).then(function(r){return r.json();}).then(function(d){
            var updates=d.updates||[];
            for(var i=0;i<updates.length;i++){
                var u=updates[i];
                if(u.type==='task_update'&&u.task){
                    _parallelTaskStates[u.task.id]=u.task;
                }else if(u.type==='group_done'){
                    stopParallelPoll();
                    return;
                }
            }
            renderParallelProgress(progDiv);
        }).catch(function(){});
    }
    function renderParallelProgress(progDiv){
        var tasks=[];var ids=Object.keys(_parallelTaskStates);
        for(var i=0;i<ids.length;i++)tasks.push(_parallelTaskStates[ids[i]]);
        if(!tasks.length)return;
        var done=tasks.filter(function(t){return t.status==='done';}).length;
        var failed=tasks.filter(function(t){return t.status==='failed';}).length;
        var cancelled=tasks.filter(function(t){return t.status==='cancelled';}).length;
        var finished=done+failed+cancelled;
        var total=tasks.length;
        var pct=total>0?Math.round(finished/total*100):0;
        var h='<div class="pp-header">';
        h+='<span>进度: '+finished+'/'+total+'</span>';
        h+='<div class="pp-bar"><div class="pp-fill" style="width:'+pct+'%"></div></div>';
        h+='<span class="pp-pct">'+pct+'%</span>';
        h+='</div>';
        h+='<div class="pp-tasks">';
        for(var i=0;i<tasks.length;i++){
            var t=tasks[i];
            var icon={'done':'✅','failed':'❌','running':'⏳','pending':'⏸','cancelled':'⏹','retrying':'🔄'}[t.status]||'⏳';
            h+='<div class="pp-task pp-'+t.status+'">';
            h+='<span class="pp-icon">'+icon+'</span>';
            h+='<span class="pp-name" title="'+esc(t.name)+'">'+esc(t.name)+'</span>';
            h+='<span class="pp-status">'+esc(t.progress_msg||t.status)+'</span>';
            if(t.duration>0)h+='<span class="pp-time">'+t.duration+'s</span>';
            if(t.status==='running'||t.status==='pending'||t.status==='retrying'){
                h+='<button class="pp-cancel-btn" onclick="cancelSubtask(\''+esc(t.id)+'\')">取消</button>';
            }
            h+='</div>';
        }
        h+='</div>';
        // 全部取消按钮
        var hasActive=tasks.some(function(t){return t.status==='running'||t.status==='pending'||t.status==='retrying';});
        if(hasActive&&_parallelGroupId){
            h+='<button class="pp-group-cancel" onclick="cancelAllSubtasks()">取消全部</button>';
        }
        progDiv.innerHTML=h;
        scrollBot(skillContainer);
    }
    window.cancelSubtask=function(taskId){
        if(!_parallelGroupId)return;
        fetch('/api/task_cancel/'+_parallelGroupId+'/'+taskId,{method:'POST'}).then(function(r){return r.json();}).then(function(d){
            if(d.success)addLog('INFO','已取消子任务: '+taskId);
        }).catch(function(){});
    };
    window.cancelAllSubtasks=function(){
        if(!_parallelGroupId)return;
        var ids=Object.keys(_parallelTaskStates);
        for(var i=0;i<ids.length;i++){
            var t=_parallelTaskStates[ids[i]];
            if(t.status==='running'||t.status==='pending'||t.status==='retrying'){
                fetch('/api/task_cancel/'+_parallelGroupId+'/'+t.id,{method:'POST'}).catch(function(){});
            }
        }
        addLog('INFO','已发送取消全部子任务请求');
    };

    function addFilenetEntry(type,msg){
        if(!filenetContainer)return;
        var d=document.createElement('div');d.style.cssText='font-size:11px;padding:3px 0;color:var(--fg-dim);border-bottom:1px solid rgba(49,50,68,0.2);font-family:Consolas,monospace;';
        d.textContent='['+now()+'] ['+type+'] '+msg;
        filenetContainer.appendChild(d);scrollBot(filenetContainer);
    }

    function addSystemMsg(text){addMessage('system',text);}

    function clearMessages(){msgContainer.innerHTML='';messageCount=0;if(statusMsgCount)statusMsgCount.textContent='0';if(statusTokens)statusTokens.textContent='0';addWelcome();}
    function addWelcome(){
        var sk=SKILLS||[];var d=document.createElement('div');d.className='message system-msg';
        d.innerHTML='<div class="msg-avatar">🤖</div><div class="msg-content"><div class="msg-header"><span class="msg-author">AI Agent</span><span class="msg-time">'+now()+'</span></div><div class="msg-body"><p>欢迎使用 AI Agent Framework Web 控制台！</p><p>拥有 <strong>'+sk.length+'</strong> 个技能。</p><p>输入 <code>/help</code> 查看系统命令。</p></div></div>';
        msgContainer.appendChild(d);messageCount++;if(statusMsgCount)statusMsgCount.textContent=messageCount;
    }

    window.clearPane = function(pane){
        if(pane==='log'&&logContainer){logContainer.innerHTML='';addLog('INFO','日志已清空');}
        else if(pane==='skill'&&skillContainer)skillContainer.innerHTML='';
        else if(pane==='filenet'&&filenetContainer)filenetContainer.innerHTML='';
    };

    // ============================================================
    // 发送消息
    // ============================================================
    async function sendMessage(){
        var text=input.value.trim();if(!text||isProcessing)return;
        if(text.startsWith('/')){handleCommand(text);input.value='';input.style.height='auto';return;}
        inputHistory.push(text);if(inputHistory.length>50)inputHistory.shift();historyIndex=-1;
        addMessage('user',text);addLog('INFO','用户: '+text.substring(0,80));
        input.value='';input.style.height='auto';toggleLoading(true);setProcessing(true);abortController=new AbortController();
        try{
            var r=await fetch('/api/chat',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({message:text}),signal:abortController.signal});
            if(!r.ok){var e=await r.json();addSystemMsg('❌ 请求失败: '+(e.error||r.statusText));toggleLoading(false);setProcessing(false);return;}
            var reader=r.body.getReader(),decoder=new TextDecoder(),buf='';
            while(true){var rd=await reader.read();if(rd.done)break;buf+=decoder.decode(rd.value,{stream:true});var lines=buf.split('\n');buf=lines.pop()||'';
                for(var i=0;i<lines.length;i++){var line=lines[i];if(line.startsWith('data: ')){var ds=line.slice(6).trim();if(!ds)continue;try{handleChunk(JSON.parse(ds));}catch(ex){console.warn('parse err',ex,ds);}}}}
        }catch(ex){if(ex.name==='AbortError')addSystemMsg('⏹ 已取消');else addSystemMsg('❌ 通信错误: '+ex.message);}
        finally{finalizeStream();toggleLoading(false);setProcessing(false);abortController=null;refreshSessions();updateStatus();}
    }

    function handleChunk(data){
        var t=data.type;
        if(t==='content'){appendStreamContent(data.content||'');}
        else if(t==='tool_start'){addSkillCall(data.tool_name,data.args,'running');addLog('INFO','调用技能: '+data.tool_name);}
        else if(t==='tool_result'){var st=data.success?'ok':'fail';addSkillCall(data.tool_name,null,st,(data.content||'').substring(0,200));addLog(data.success?'INFO':'WARN','技能 '+data.tool_name+': '+(data.success?'OK':'FAIL'));}
        else if(t==='filenet_entry'){addFilenetEntry(data.category||data.event||'TOOL',data.summary||data.tool_name);}
        else if(t==='system_hint'){addSystemMsg('💡 '+data.content);addLog('INFO','系统提示: '+(data.content||'').substring(0,80));}
        else if(t==='error'){addSystemMsg('❌ '+(data.content||'未知错误'));addLog('ERROR',data.content||'未知错误');}
    }

    async function handleCommand(cmd){
        addMessage('user',cmd);
        try{var r=await fetch('/api/command',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({command:cmd})});var result=await r.json();
        if(result.action==='clear'){clearMessages();return;}
        if(result.action==='quit'){addSystemMsg(result.message);return;}
        addSystemMsg(result.message||result.error||'完成');
        if(cmd.startsWith('/new')){
            clearMessages();refreshSessions();updateStatus();
        }else if(cmd.startsWith('/switch')){
            refreshSessions();updateStatus();
            var parts=cmd.split(/\s+/);if(parts.length>1){await loadConversation(parts[1]);checkPendingTask();}
        }}catch(ex){addSystemMsg('❌ 命令执行失败: '+ex.message);}
    }

    function cancelStream(){
        if(abortController)abortController.abort();
        // 通知服务器取消后台任务
        fetch('/api/chat/cancel',{method:'POST'}).catch(function(){});
        toggleLoading(false);setProcessing(false);
    }

    // ============================================================
    // 会话管理（修复删除逻辑）
    // ============================================================
    async function newSession(name){
        // 如果后台有轮询，先停止
        if (_pendingPollTimer) { clearInterval(_pendingPollTimer); _pendingPollTimer = null; }
        var body = {};
        if(name&&name.trim())body.name=name.trim();
        try{var r=await fetch('/api/sessions/new',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});var d=await r.json();if(d.success){currentSession=d.session_id;if(currentSessionLabel)currentSessionLabel.textContent=currentSession;clearMessages();refreshSessions();updateStatus();addLog('INFO','新会话: '+currentSession);checkPendingTask();if(DEMO_MODE){browseFiles('.');}}else{addSystemMsg('❌ 创建失败: '+(d.error||d.message||'未知错误'));addLog('ERROR','创建会话失败: '+JSON.stringify(d));}}catch(ex){addSystemMsg('❌ 创建会话失败: '+ex.message);addLog('ERROR','创建会话异常: '+ex.message);}
    }

    // ── 命名会话弹窗（主题适配，非原生 prompt）──
    window.showNewSessionDialog = function(){
        var old = document.getElementById('inline-dialog');
        if (old) old.remove();

        var overlay = document.createElement('div');
        overlay.className = 'inline-dialog-overlay';
        overlay.id = 'inline-dialog';
        overlay.onclick = function(e) { if (e.target === overlay) overlay.remove(); };

        var html = '<div class="inline-dialog" onclick="event.stopPropagation()">';
        html += '<h3>🆕 新建会话</h3>';
        html += '<label style="font-size:12px;color:var(--dim);display:block;margin-bottom:4px;">会话名称（可选，留空自动生成时间戳）</label>';
        html += '<input class="id-field" id="session-name-input" placeholder="例如：渗透测试" value="">';
        html += '<div class="id-actions">';
        html += '<button class="ss-btn" id="session-cancel-btn">取消</button>';
        html += '<button class="ss-btn ss-btn-primary" id="session-confirm-btn">创建</button>';
        html += '</div></div>';

        overlay.innerHTML = html;
        document.body.appendChild(overlay);

        var input = document.getElementById('session-name-input');
        var confirmBtn = document.getElementById('session-confirm-btn');
        var cancelBtn = document.getElementById('session-cancel-btn');

        function doCreate() {
            overlay.remove();
            newSession(input.value.trim());
        }
        confirmBtn.onclick = doCreate;
        cancelBtn.onclick = function() { overlay.remove(); };
        input.onkeydown = function(e) {
            if (e.key === 'Enter') doCreate();
            else if (e.key === 'Escape') overlay.remove();
        };
        setTimeout(function() { input.focus(); input.select(); }, 80);
    };

    async function switchSession(sid){
        if(!sid||sid===currentSession)return;
        if (_pendingPollTimer) { clearInterval(_pendingPollTimer); _pendingPollTimer = null; }
        setProcessing(false); toggleLoading(false);
        try{
            var r=await fetch('/api/sessions/switch',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({session_id:sid})});
            if(!r.ok){
                // 404 等：会话可能已被删除，刷新列表并提示
                addLog('WARN','切换会话失败 HTTP '+r.status+': '+sid);
                refreshSessions();
                addSystemMsg('⚠️ 会话「'+sid+'」可能已被删除，已刷新列表');
                return;
            }
            var d=await r.json();
            if(d.success){
                currentSession=sid;if(currentSessionLabel)currentSessionLabel.textContent=sid;
                await loadConversation(sid);refreshSessions();updateStatus();
                addLog('INFO','已切换到: '+sid);
                checkPendingTask();
                // 演示模式：切换文件浏览到新会话 workspace
                if(DEMO_MODE){browseFiles('.');}
            }else{
                addLog('WARN','切换失败: '+(d.error||''));
                // 会话不存在时刷新列表
                if(d.error&&d.error.indexOf('不存在')>=0) refreshSessions();
                addSystemMsg('⚠️ '+(d.error||'切换失败'));
            }
        }catch(ex){
            addSystemMsg('❌ 切换会话失败: '+ex.message);
            refreshSessions();
        }
    }

    async function deleteSelectedSession(){
        if(!sessionSelect)return;
        var sid = sessionSelect.value;
        if (!sid) { addSystemMsg('⚠️ 没有可删除的会话'); return; }
        if (!confirm('确定要删除会话「'+sid+'」吗？')) return;

        var isCurrent = (sid === currentSession);
        try{
            var r=await fetch('/api/sessions/delete',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({session_id:sid})});
            var d=await r.json();
            if(d.success){
                addLog('INFO','已删除会话: '+sid);
                if(isCurrent){
                    // 当前会话被删除，自动创建新会话
                    await newSession();
                } else {
                    refreshSessions();
                }
            } else {
                addSystemMsg('❌ 删除失败: '+(d.error||'未知错误'));
            }
        }catch(ex){addSystemMsg('❌ 删除失败: '+ex.message);}
    }

    async function refreshSessions(){
        try{
            var r=await fetch('/api/sessions');var d=await r.json();
            sessionList=d.sessions||[];
            // 以服务端返回的 current 为准（而非前端本地变量）
            if(d.current)currentSession=d.current;
            renderSessionSelect();
            if(currentSessionLabel)currentSessionLabel.textContent=currentSession;
        }catch(ex){console.warn('refresh sessions fail',ex);}
    }

    function renderSessionSelect(){
        if(!sessionSelect)return;
        sessionSelect.innerHTML='';
        for(var i=0;i<sessionList.length;i++){
            var opt=document.createElement('option');opt.value=sessionList[i];opt.textContent=sessionList[i];
            if(sessionList[i]===currentSession)opt.selected=true;sessionSelect.appendChild(opt);
        }
    }

    async function loadConversation(sid){
        try{var r=await fetch('/api/conversation');var d=await r.json();msgContainer.innerHTML='';messageCount=0;
            if(d.messages&&d.messages.length>0){for(var i=0;i<d.messages.length;i++){var msg=d.messages[i];
                if(msg.role==='user')addMessage('user',msg.content);
                else if(msg.role==='assistant')addMessage('ai',msg.content);
                else if(msg.role==='system'){if(msg.content&&msg.content.indexOf('可用技能清单')===-1)addMessage('system',msg.content);}
                else if(msg.role==='tool'&&msg.name){
                    var isErr=msg.content&&(msg.content.indexOf('错误')===0||msg.content.indexOf('Error')===0||msg.content.indexOf('error')===0);
                    addSkillCall(msg.name,null,isErr?'fail':'ok',msg.content.substring(0,200));}}}
            else{addWelcome();}
            if(statusMsgCount)statusMsgCount.textContent=messageCount;scrollBot(msgContainer.parentElement||msgContainer);}catch(ex){console.warn('load conv fail',ex);}
    }

    // ============================================================
    // 保存
    // ============================================================
    async function saveConversation(){
        try{var r=await fetch('/api/save',{method:'POST'});var d=await r.json();if(d.success){addSystemMsg('✅ 对话已保存');addLog('INFO','对话已保存');}else addSystemMsg('❌ 保存失败');}catch(ex){addSystemMsg('❌ 保存失败: '+ex.message);}
    }

    async function updateStatus(){
        try{var r=await fetch('/api/status');var d=await r.json();if(d.message_count!==undefined){messageCount=d.message_count;if(statusMsgCount)statusMsgCount.textContent=messageCount;}if(d.estimated_tokens!==undefined&&statusTokens){statusTokens.textContent=d.estimated_tokens;}}catch(ex){}
    }

    // ============================================================
    // 文件浏览器
    // ============================================================
    var fileBrowsing = false;
    var currentFilePath = '';

    window.browseFiles = function(path) {
        if (fileBrowsing) return;
        var p = path || (filePathInput ? filePathInput.value : '');
        if (!p) p = '.';
        loadFileTree(p);
    };

    function loadFileTree(path) {
        if (fileBrowsing) return;
        fileBrowsing = true;
        if (fileTree) fileTree.innerHTML = '<div class="ft-loading">📂 加载中...</div>';
        if (filePathInput) filePathInput.value = path;

        currentFilePath = path;
        fetch('/api/files', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({path: path})
        })
        .then(function(r) { return r.json(); })
        .then(function(data) {
            fileBrowsing = false;
            if (data.error) {
                // 演示模式越权：弹窗提示后自动返回 workspace
                showToast('⛔ ' + data.error, 'error');
                if (fileTree) fileTree.innerHTML = '<div class="ft-loading">🔙 返回工作目录...</div>';
                setTimeout(function() { browseFiles('.'); }, 1000);
                return;
            }
            if (data.type === 'file') {
                renderFileContent(data);
                return;
            }
            renderFileTree(data);
        })
        .catch(function(err) {
            fileBrowsing = false;
            if (fileTree) fileTree.innerHTML = '<div class="ft-error">❌ 请求失败: '+esc(err.message)+'</div>';
        });
    }

    // ── Toast 提示（主题适配，自动消失）──
    var _toastTimer = null;
    function showToast(msg, type) {
        var old = document.getElementById('global-toast');
        if (old) old.remove();
        if (_toastTimer) clearTimeout(_toastTimer);

        var toast = document.createElement('div');
        toast.id = 'global-toast';
        toast.className = 'global-toast toast-' + (type || 'info');
        toast.textContent = msg;
        document.body.appendChild(toast);

        // 触发动画
        requestAnimationFrame(function() { toast.classList.add('show'); });

        _toastTimer = setTimeout(function() {
            toast.classList.remove('show');
            setTimeout(function() { if (toast.parentNode) toast.remove(); }, 300);
        }, 2000);
    }

    function renderFileTree(data) {
        if (!fileTree) return;
        var html = '';

        // 返回上级
        if (data.path && data.path !== data.path.replace(/[\/\\][^\/\\]+$/, '')) {
            var parentPath = data.path.replace(/[\/\\][^\/\\]+$/, '');
            if (parentPath === '') parentPath = '/';
            html += '<div class="ft-back" onclick="browseFiles(\''+escAttr(parentPath)+'\')">⬆ ..</div>';
        }

        // 目录内容
        var items = data.items || [];
        var currentDir = data.path || '';
        for (var i = 0; i < items.length; i++) {
            var item = items[i];
            var icon = item.is_dir ? '📁' : '📄';
            var sizeStr = item.is_dir ? '' : formatSize(item.size);
            var cls = item.is_dir ? 'ft-item ft-dir' : 'ft-item';
            var pathEsc = escAttr(item.path);
            var nameEsc = esc(item.name);

            if (item.is_dir) {
                // 目录：单击导航，带删除按钮
                html += '<div class="'+cls+'" onclick="browseFiles(\''+pathEsc+'\')" data-path="'+pathEsc+'" data-name="'+nameEsc+'">';
                html += '<span class="ft-icon">'+icon+'</span>';
                html += '<span class="ft-name">'+nameEsc+'</span>';
                html += '<button class="ft-del" onclick="event.stopPropagation();deleteFileItem(\''+pathEsc+'\',\''+nameEsc+'\',true)" title="删除">✕</button>';
                html += '</div>';
            } else {
                // 文件：单击在侧栏预览，双击弹窗大窗，带删除按钮
                html += '<div class="'+cls+'"';
                html += ' data-path="'+pathEsc+'"';
                html += ' data-name="'+nameEsc+'"';
                html += ' onclick="fileSingleClick(this)"';
                html += ' ondblclick="fileDoubleClick(this)"';
                html += '>';
                html += '<span class="ft-icon">'+icon+'</span>';
                html += '<span class="ft-name">'+nameEsc+'</span>';
                if (sizeStr) html += '<span class="ft-size">'+sizeStr+'</span>';
                html += '<button class="ft-del" onclick="event.stopPropagation();deleteFileItem(\''+pathEsc+'\',\''+nameEsc+'\',false)" title="删除">✕</button>';
                html += '</div>';
            }
        }
        if (items.length === 0) html += '<div class="ft-loading">(空目录)</div>';
        fileTree.innerHTML = html;
        // 更新删除选中按钮
        var delBtn = document.getElementById('btn-delete-selected');
        if (delBtn) delBtn.style.display = 'none';
    }

    // ── 文件单击/双击分离 ──
    var _clickTimer = null;

    window.fileSingleClick = function(el) {
        var path = el.getAttribute('data-path');
        if (!path) return;
        if (_clickTimer) { clearTimeout(_clickTimer); _clickTimer = null; }
        // 延迟执行，等待看是否有双击事件
        _clickTimer = setTimeout(function() {
            _clickTimer = null;
            // 在侧栏打开预览
            browseFiles(path);
        }, 280);
    };

    window.fileDoubleClick = function(el) {
        var path = el.getAttribute('data-path');
        if (!path) return;
        if (_clickTimer) { clearTimeout(_clickTimer); _clickTimer = null; }
        // 双击：在大弹窗中打开
        openFilePreview(path);
    };

    // ── 文件预览弹窗 ──
    var _modalFilePath = '';    // 当前弹窗中的文件路径
    var _modalFileContent = ''; // 当前弹窗中的文件内容（原始）
    var _isEditing = false;     // 是否处于编辑模式

    window.openFilePreview = function(path) {
        var modal = document.getElementById('file-modal');
        var title = document.getElementById('modal-file-title');
        var body = document.getElementById('modal-file-body');
        var info = document.getElementById('modal-file-info');
        var editBtn = document.getElementById('modal-edit-btn');
        var saveBtn = document.getElementById('modal-save-btn');
        if (!modal || !body) return;

        // 重置编辑状态
        _isEditing = false;
        if (editBtn) { editBtn.textContent = '✏️ 编辑'; editBtn.classList.remove('editing'); }
        if (saveBtn) saveBtn.style.display = 'none';

        _modalFilePath = path;
        modal.style.display = 'flex';
        if (title) title.textContent = '📄 加载中...';
        if (body) body.innerHTML = '<div class="ft-loading" style="padding:40px;text-align:center;font-size:14px;">📂 加载中...</div>';
        if (info) info.textContent = '';

        fetch('/api/files', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({path: path})
        })
        .then(function(r) { return r.json(); })
        .then(function(data) {
            if (data.error) {
                if (body) body.innerHTML = '<div class="ft-error" style="padding:40px;text-align:center;font-size:14px;">❌ '+esc(data.error)+'</div>';
                if (editBtn) editBtn.style.display = 'none';
                return;
            }
            if (data.type === 'dir') {
                // 如果是目录，加载目录列表
                _modalFilePath = '';
                if (title) title.textContent = '📁 '+esc(data.name);
                if (info) info.textContent = data.path+' | '+data.items.length+' 项';
                if (editBtn) editBtn.style.display = 'none';
                var h = '<div style="padding:12px 16px;">';
                var items = data.items || [];
                for (var i=0;i<items.length;i++) {
                    var ic = items[i].is_dir ? '📁' : '📄';
                    h += '<div class="ft-item" onclick="openFilePreview(\''+escAttr(items[i].path)+'\')" style="padding:4px 0;">';
                    h += '<span class="ft-icon">'+ic+'</span><span class="ft-name">'+esc(items[i].name)+'</span></div>';
                }
                if (items.length===0) h += '<div class="ft-loading" style="padding:8px 0;">(空目录)</div>';
                h += '</div>';
                if (body) body.innerHTML = h;
                return;
            }
            // 文件内容
            _modalFilePath = data.path;
            _modalFileContent = data.content || '';
            if (title) title.textContent = '📄 '+esc(data.name);
            if (info) info.textContent = data.path+' | '+formatSize(data.size);
            if (editBtn) { editBtn.style.display = ''; editBtn.textContent = '✏️ 编辑'; editBtn.classList.remove('editing'); }
            if (saveBtn) saveBtn.style.display = 'none';
            var ext = (data.name||'').split('.').pop().toLowerCase();
            if (TEXT_EXTENSIONS.indexOf(ext) > -1 || data.name.indexOf('.') === -1) {
                var content = data.content || '';
                if (data.too_large) content += '\n\n... (文件过大，仅显示前 50000 字符)';
                if (body) body.innerHTML = '<pre id="modal-pre">'+esc(content)+'</pre>';
            } else {
                if (body) body.innerHTML = '<div class="ft-loading" style="padding:40px;text-align:center;font-size:14px;">📄 二进制文件，无法预览文本内容</div>';
                if (editBtn) editBtn.style.display = 'none';
            }
        })
        .catch(function(err) {
            if (body) body.innerHTML = '<div class="ft-error" style="padding:40px;text-align:center;font-size:14px;">❌ 请求失败: '+esc(err.message)+'</div>';
            if (editBtn) editBtn.style.display = 'none';
        });
    };

    // ── 切换编辑模式 ──
    window.toggleFileEdit = function() {
        var body = document.getElementById('modal-file-body');
        var editBtn = document.getElementById('modal-edit-btn');
        var saveBtn = document.getElementById('modal-save-btn');
        if (!body || !editBtn) return;

        _isEditing = !_isEditing;
        if (_isEditing) {
            // 进入编辑模式：pre → textarea
            var pre = body.querySelector('pre');
            if (!pre) { _isEditing = false; return; }
            var text = pre.textContent || '';
            // 去掉可能附加的截断提示
            text = text.replace(/\n\.\.\. \(文件过大.*/, '');
            var ta = document.createElement('textarea');
            ta.id = 'modal-textarea';
            ta.value = text;
            body.innerHTML = '';
            body.appendChild(ta);
            editBtn.textContent = '👁️ 预览';
            editBtn.classList.add('editing');
            if (saveBtn) saveBtn.style.display = '';
            // 聚焦并跳转到末尾
            ta.focus();
            ta.selectionStart = ta.selectionEnd = ta.value.length;
        } else {
            // 退出编辑模式（不保存）：textarea → pre
            var ta = document.getElementById('modal-textarea');
            if (ta) {
                var preview = document.createElement('pre');
                preview.id = 'modal-pre';
                preview.textContent = ta.value;
                body.innerHTML = '';
                body.appendChild(preview);
            }
            editBtn.textContent = '✏️ 编辑';
            editBtn.classList.remove('editing');
            if (saveBtn) saveBtn.style.display = 'none';
        }
    };

    // ── 保存文件 ──
    window.saveFileEdit = function() {
        var ta = document.getElementById('modal-textarea');
        var saveBtn = document.getElementById('modal-save-btn');
        var info = document.getElementById('modal-file-info');
        if (!ta || !_modalFilePath) return;
        if (saveBtn) { saveBtn.disabled = true; saveBtn.textContent = '⏳ 保存中...'; }

        var newContent = ta.value;
        fetch('/api/files/save', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({path: _modalFilePath, content: newContent})
        })
        .then(function(r) { return r.json(); })
        .then(function(data) {
            if (data.success) {
                _modalFileContent = newContent;
                // 切换回预览模式
                _isEditing = false;
                var body = document.getElementById('modal-file-body');
                var editBtn = document.getElementById('modal-edit-btn');
                if (body) body.innerHTML = '<pre id="modal-pre">'+esc(newContent)+'</pre>';
                if (editBtn) { editBtn.textContent = '✏️ 编辑'; editBtn.classList.remove('editing'); }
                if (saveBtn) { saveBtn.style.display = 'none'; }
                if (info) info.textContent = _modalFilePath+' | '+formatSize(newContent.length)+' | ✅ 已保存';
                // 同步刷新侧边栏预览
                if (filePathInput && filePathInput.value) browseFiles(filePathInput.value);
            } else {
                if (info) info.textContent = '❌ 保存失败: '+(data.error||'未知错误');
            }
        })
        .catch(function(err) {
            if (info) info.textContent = '❌ 保存失败: '+err.message;
        })
        .finally(function() {
            if (saveBtn) { saveBtn.disabled = false; saveBtn.textContent = '💾 保存'; }
        });
    };

    window.closeFilePreview = function(event) {
        if (event) {
            if (event.target === event.currentTarget) {
                _doClosePreview();
            }
            return;
        }
        _doClosePreview();
    };

    function _doClosePreview() {
        var modal = document.getElementById('file-modal');
        if (modal) modal.style.display = 'none';
        _isEditing = false;
        _modalFilePath = '';
        _modalFileContent = '';
    }

    function renderFileContent(data) {
        if (!fileTree) return;
        var html = '';
        // 返回目录
        var dirPath = data.path.replace(/[\/\\][^\/\\]+$/, '');
        if (dirPath === '') dirPath = '/';
        html += '<div class="ft-back" onclick="browseFiles(\''+escAttr(dirPath)+'\')">⬆ 返回目录</div>';
        html += '<div class="ft-item" style="color:var(--accent);font-weight:600;padding:4px 0;">📄 '+esc(data.name)+' <span class="ft-size">'+formatSize(data.size)+'</span></div>';
        // 检测是否为文本文件
        var ext = (data.name||'').split('.').pop().toLowerCase();
        if (TEXT_EXTENSIONS.indexOf(ext) > -1 || data.name.indexOf('.') === -1) {
            html += '<pre style="background:#11111b;border:1px solid var(--border);border-radius:4px;padding:8px;margin-top:4px;font-size:11px;line-height:1.4;color:var(--green);max-height:300px;overflow-y:auto;white-space:pre-wrap;word-break:break-all;">'+esc(data.content||'')+'</pre>';
            if (data.too_large) html += '<div class="ft-loading">(文件过大，仅显示前 50000 字符)</div>';
        } else {
            html += '<div class="ft-loading">(二进制文件，无法预览)</div>';
        }
        fileTree.innerHTML = html;
    }

    function escAttr(s) { return (s||'').replace(/'/g,"\\'").replace(/\\/g,"\\\\"); }

    function formatSize(s) {
        if (!s) return '';
        if (s < 1024) return s+'B';
        if (s < 1048576) return (s/1024).toFixed(1)+'KB';
        return (s/1048576).toFixed(1)+'MB';
    }

    // ============================================================
    // 文件增删操作
    // ============================================================

    // ── 新建文件对话框 ──
    window.showNewFileDialog = function() {
        var dir = filePathInput ? filePathInput.value : '.';
        showInlineDialog('📄 新建文件', '文件名:', '', 'file', function(name) {
            if (!name) return;
            createNewFileItem(dir, name, false, '');
        });
    };

    // ── 新建文件夹对话框 ──
    window.showNewFolderDialog = function() {
        var dir = filePathInput ? filePathInput.value : '.';
        showInlineDialog('📁 新建文件夹', '文件夹名:', '', 'folder', function(name) {
            if (!name) return;
            createNewFileItem(dir, name, true, '');
        });
    };

    // ── 通用内联对话框 ──
    function showInlineDialog(title, label, placeholder, type, callback) {
        // 移除已存在的弹窗
        var old = document.getElementById('inline-dialog');
        if (old) old.remove();

        var overlay = document.createElement('div');
        overlay.className = 'inline-dialog-overlay';
        overlay.id = 'inline-dialog';
        overlay.onclick = function(e) { if (e.target === overlay) overlay.remove(); };

        var html = '<div class="inline-dialog">';
        html += '<h3>'+title+'</h3>';
        html += '<label style="font-size:12px;color:var(--dim);display:block;margin-bottom:4px;">'+label+'</label>';
        html += '<input class="id-field" id="id-name-input" placeholder="'+placeholder+'" autofocus>';
        html += '<div class="id-actions">';
        html += '<button class="ss-btn" onclick="document.getElementById(\'inline-dialog\').remove()">取消</button>';
        html += '<button class="ss-btn ss-btn-primary" id="id-confirm-btn">确定</button>';
        html += '</div></div>';

        overlay.innerHTML = html;
        document.body.appendChild(overlay);

        var input = document.getElementById('id-name-input');
        var confirmBtn = document.getElementById('id-confirm-btn');

        function confirm() {
            var val = input.value.trim();
            if (val) {
                overlay.remove();
                callback(val);
            }
        }
        confirmBtn.onclick = confirm;
        input.onkeydown = function(e) { if (e.key === 'Enter') confirm(); else if (e.key === 'Escape') overlay.remove(); };
        setTimeout(function() { input.focus(); }, 50);
    }

    // ── 调用 API 创建文件/目录 ──
    function createNewFileItem(parent, name, isDir, content) {
        addLog('INFO', '创建'+(isDir?'目录':'文件')+': '+name);
        fetch('/api/files/create', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({parent: parent, name: name, is_dir: isDir, content: content})
        })
        .then(function(r) { return r.json(); })
        .then(function(data) {
            if (data.success) {
                addLog('INFO', (isDir?'目录':'文件')+'已创建: '+name);
                browseFiles(parent);
            } else {
                addLog('ERROR', '创建失败: '+(data.error||'未知错误'));
                alert('❌ 创建失败: '+(data.error||'未知错误'));
            }
        })
        .catch(function(err) {
            addLog('ERROR', '创建失败: '+err.message);
            alert('❌ 创建失败: '+err.message);
        });
    }

    // ── 删除文件/目录项（hover 按钮调用） ──
    window.deleteFileItem = function(path, name, isDir) {
        var msg = isDir ? '确定要删除目录「'+name+'」及其所有内容吗？' : '确定要删除文件「'+name+'」吗？';
        if (!confirm(msg)) return;

        var parentDir = path.replace(/[\/\\][^\/\\]+$/, '');
        if (parentDir === '') parentDir = '/';

        addLog('INFO', '删除: '+name);
        fetch('/api/files/delete', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({path: path, recursive: isDir})
        })
        .then(function(r) { return r.json(); })
        .then(function(data) {
            if (data.success) {
                addLog('INFO', '已删除: '+name);
                browseFiles(parentDir);
            } else {
                addLog('ERROR', '删除失败: '+(data.error||'未知错误'));
                alert('❌ 删除失败: '+(data.error||'未知错误'));
            }
        })
        .catch(function(err) {
            addLog('ERROR', '删除失败: '+err.message);
            alert('❌ 删除失败: '+err.message);
        });
    };

    // ── 删除选中的文件 ──
    window.deleteSelectedFile = function() {
        // 从当前文件树中找到选中项（可通过高亮或标记识别）
        // 简化：直接从 filePathInput 当前目录 + 用户选择
        var fileTreeEl = document.getElementById('file-tree');
        if (!fileTreeEl) return;
        // 查找第一个带 .selected 类的元素（暂不支持，兜底提示）
        alert('请将鼠标移到文件/目录上点击右侧的 ✕ 按钮删除。\n或双击文件在大窗中操作。');
    };

    // ============================================================
    // 技能标签
    // ============================================================
    function renderSkillTags(){
        var el=document.getElementById('s-skills-list');
        if(!el||!SKILLS)return;el.innerHTML='';
        for(var i=0;i<SKILLS.length;i++){var tag=document.createElement('span');tag.className='ss-tag';tag.textContent=SKILLS[i];el.appendChild(tag);}
    }

    // ============================================================
    // 初始化
    // ============================================================
    function init(){
        // 默认侧边栏隐藏
        if(sidebar){sidebar.classList.add('sidebar-hidden');}
        if(toggleBtn)toggleBtn.style.left = '8px';
        sidebarVisible = false;

        renderSkillTags();
        // 演示模式：文件浏览默认指向 workspace
        if (DEMO_MODE && filePathInput) filePathInput.value = WORKSPACE;
        addLog('INFO','Web GUI 已就绪'+(DEMO_MODE?' (演示模式)':''));
        addLog('INFO','模型: '+(document.getElementById('s-status-model')?.textContent||'?'));

        // 第一步：从 API 刷新会话列表（不依赖模板变量）
        refreshSessions().then(function() {
            addLog('INFO','技能: '+SKILLS.length+' 个');
            addLog('INFO','会话: '+currentSession);
            return loadConversation(currentSession);
        }).then(function() {
            refreshSessions();
            checkPendingTask();
        }).catch(function(err) {
            addLog('ERROR', '初始化加载失败: '+err.message);
            refreshSessions();
            checkPendingTask();
        });

        // 演示模式：加载 workspace 目录；否则加载项目根
        setTimeout(function() {
            browseFiles('.');
        }, 500);

        // 输入事件
        input.addEventListener('keydown', function(e){
            if(e.key==='Enter'&&(e.ctrlKey||e.metaKey)){e.preventDefault();sendMessage();}
            else if(e.key==='Escape'){if(isProcessing)cancelStream();}
            else if(e.key==='ArrowUp'&&!e.shiftKey){
                if(inputHistory.length>0){e.preventDefault();if(historyIndex===-1)historyIndex=inputHistory.length-1;else if(historyIndex>0)historyIndex--;input.value=inputHistory[historyIndex];}
            }else if(e.key==='ArrowDown'&&!e.shiftKey){
                if(inputHistory.length>0&&historyIndex>=0){e.preventDefault();if(historyIndex<inputHistory.length-1){historyIndex++;input.value=inputHistory[historyIndex];}else{historyIndex=-1;input.value='';}}
            }
        });
        input.addEventListener('input',function(){this.style.height='auto';this.style.height=Math.min(this.scrollHeight,150)+'px';});
        document.addEventListener('keydown',function(e){
            if(e.key==='n'&&(e.ctrlKey||e.metaKey)){e.preventDefault();showNewSessionDialog();}
            // Ctrl+S 保存编辑的文件
            if(e.key==='s'&&(e.ctrlKey||e.metaKey)){
                var fm=document.getElementById('file-modal');
                if(fm&&fm.style.display!=='none'&&_isEditing){e.preventDefault();saveFileEdit();}
            }
            // Esc 关闭文件预览弹窗
            if(e.key==='Escape'){
                var fm=document.getElementById('file-modal');
                if(fm&&fm.style.display!=='none'){fm.style.display='none';e.preventDefault();}
            }
        });
        setInterval(updateStatus,30000);
    }

    // ── 检查后台任务状态 ──
    var _pendingPollTimer = null;
    var _pendingChunkIndex = 0;

    function checkPendingTask() {
        _pendingChunkIndex = 0;
        fetch('/api/conversation/pending?last=0')
        .then(function(r) {
            if (!r.ok) throw new Error('HTTP '+r.status);
            return r.json();
        })
        .then(function(data) {
            if (data.pending && (data.status === 'running' || data.status === 'pending')) {
                addLog('INFO', '检测到后台任务正在进行中...');
                addSystemMsg('🔄 后台任务执行中，正在恢复流式输出...');
                setProcessing(true);
                toggleLoading(true);
                applyChunks(data.new_chunks || []);
                _pendingChunkIndex = data.total_chunks || 0;
                if (_pendingPollTimer) clearInterval(_pendingPollTimer);
                _pendingPollTimer = setInterval(pollPendingStatus, 1500);
            } else if (data.pending && data.status === 'error') {
                addLog('ERROR', '后台任务失败: '+(data.error||'未知错误'));
                addSystemMsg('❌ 后台任务失败: '+(data.error||'未知错误'));
                setProcessing(false);
                toggleLoading(false);
            }
            // idle/其他：正常状态，不显示
        })
        .catch(function(err) {
            addLog('WARN', '检查后台任务失败: '+err.message);
        });
    }

    function pollPendingStatus() {
        fetch('/api/conversation/pending?last=' + _pendingChunkIndex)
        .then(function(r) { return r.json(); })
        .then(function(data) {
            if (data.new_chunks && data.new_chunks.length > 0) {
                applyChunks(data.new_chunks);
                _pendingChunkIndex = data.total_chunks || _pendingChunkIndex;
            }
            if (!data.pending || data.status === 'done' || data.status === 'error' || data.status === 'idle') {
                if (_pendingPollTimer) { clearInterval(_pendingPollTimer); _pendingPollTimer = null; }
                setProcessing(false);
                toggleLoading(false);
                finalizeStream();
                // 重新加载完整对话并等待完成
                loadConversation(currentSession).then(function() {
                    addLog('INFO', '后台任务已完成，对话已刷新');
                    addSystemMsg('✅ 后台任务已完成');
                });
            }
        })
        .catch(function(err) {
            addLog('WARN', '轮询后台任务失败: '+err.message);
            // 连续失败 3 次后停止
            if (!pollPendingStatus._failCount) pollPendingStatus._failCount = 0;
            pollPendingStatus._failCount++;
            if (pollPendingStatus._failCount >= 3) {
                if (_pendingPollTimer) { clearInterval(_pendingPollTimer); _pendingPollTimer = null; }
                setProcessing(false);
                toggleLoading(false);
                addLog('ERROR', '轮询多次失败，已停止。请刷新页面。');
            }
        });
    }

    // ── 将 chunk 列表应用到前端（模拟流式） ──
    function applyChunks(chunks) {
        if (!chunks || chunks.length === 0) return;
        for (var i = 0; i < chunks.length; i++) {
            var chunk = chunks[i];
            var t = chunk.type;
            if (t === 'content') {
                appendStreamContent(chunk.content || '');
            } else if (t === 'tool_start') {
                addSkillCall(chunk.tool_name, chunk.args, 'running');
                addLog('INFO', '调用技能: '+chunk.tool_name);
            } else if (t === 'tool_result') {
                var st = chunk.success ? 'ok' : 'fail';
                addSkillCall(chunk.tool_name, null, st, (chunk.content||'').substring(0,200));
                addLog(chunk.success?'INFO':'WARN', '技能 '+chunk.tool_name+': '+(chunk.success?'OK':'FAIL'));
            } else if (t === 'filenet_entry') {
                addFilenetEntry(chunk.category || chunk.event || 'TOOL', chunk.summary || chunk.tool_name);
            } else if (t === 'system_hint') {
                addSystemMsg('💡 '+chunk.content);
                addLog('INFO', '系统提示: '+(chunk.content||'').substring(0,80));
            } else if (t === 'error') {
                addSystemMsg('❌ '+(chunk.content||'未知错误'));
                addLog('ERROR', chunk.content||'未知错误');
            }
        }
    }

    window.sendMessage=sendMessage;window.cancelStream=cancelStream;window.newSession=newSession;window.showNewSessionDialog=showNewSessionDialog;
    window.switchSession=switchSession;window.refreshSessions=refreshSessions;window.clearMessages=clearMessages;
    window.saveConversation=saveConversation;window.deleteSelectedSession=deleteSelectedSession;
    window.clearPane=clearPane;window.browseFiles=browseFiles;
    window.openFilePreview=openFilePreview;window.closeFilePreview=closeFilePreview;
    window.fileSingleClick=fileSingleClick;window.fileDoubleClick=fileDoubleClick;

    if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',init);else init();
})();
