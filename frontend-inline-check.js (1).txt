
/* CONEXÃO PÚBLICA DERIV — SOMENTE DADOS DE MERCADO, SEM NEGOCIAÇÃO */
const DERIV_WS_URL = "wss://api.derivws.com/trading/v1/options/ws/public";
const DERIV_ASSETS = {
    "1HZ100V": "Volatility 100 (1s)",
    "1HZ75V": "Volatility 75 (1s)",
    "1HZ50V": "Volatility 50 (1s)",
    "1HZ25V": "Volatility 25 (1s)",
    "1HZ10V": "Volatility 10 (1s)",
    "stpRNG": "Step Index 100",
    "stpRNG2": "Step Index 200",
    "JD10": "Jump 10",
    "JD25": "Jump 25",
    "JD50": "Jump 50",
    "JD75": "Jump 75"
};
let derivSymbol = "1HZ100V";
const DERIV_AUTO_KEY = "exnova_v18_reconexao_ativa";
let derivSocket = null;
let derivReconnectTimer = null;
let reconexaoAtiva = false;
let atrasoReconexao = 1500;
let ultimoM1 = [];
let ultimoM5 = [];
let derivReqId = 1;
let derivLiveCandle = null;
let ultimaVelaM1Analisada = null;
let processarSinalAutomatico = false;

async function selecionarAtivoDeriv(novoSymbol){
    const seletor=document.getElementById("selectedAsset");
    const anterior=derivSymbol;
    if(!Object.prototype.hasOwnProperty.call(DERIV_ASSETS,novoSymbol)){
        if(seletor)seletor.value=anterior;
        alert("Ativo não permitido.");return;
    }
    // Confere o estado real no servidor antes de permitir a troca.
    if(serverKey){
        try{
            const r=await fetch(EXNOVA_BACKEND_URL+"/api/robot/status",{headers:{"Authorization":"Bearer "+serverKey},cache:"no-store"});
            const d=await r.json();
            if(!r.ok||!d.ok)throw new Error(d.error||"Não foi possível confirmar o estado do motor.");
            statusMotorServidor=d.status||{};
            if(statusMotorServidor.busy===true||statusMotorServidor.running===true||statusMotorServidor.starting===true||statusMotorServidor.activeContractId||statusMotorServidor.buyPending||statusMotorServidor.proposalPending){
                if(seletor)seletor.value=anterior;
                alert("Não é possível trocar o ativo enquanto o motor, uma compra ou um contrato estiver ativo. Pare o robô e aguarde o encerramento completo.");
                atualizarPainelAuto();return;
            }
        }catch(e){
            if(backendValidated){if(seletor)seletor.value=anterior;alert("Não foi possível verificar a segurança do motor: "+e.message+". A troca foi cancelada.");return;}
        }
    }else if(statusMotorServidor&&(statusMotorServidor.busy||statusMotorServidor.running||statusMotorServidor.starting||statusMotorServidor.activeContractId)){
        if(seletor)seletor.value=anterior;
        alert("Confirme que o motor está desligado antes de trocar o ativo.");return;
    }
    if(novoSymbol===anterior)return;
    const reconectar=reconexaoAtiva;
    if(derivReconnectTimer){clearTimeout(derivReconnectTimer);derivReconnectTimer=null;}
    if(derivSocket){const old=derivSocket;derivSocket=null;old.onopen=old.onmessage=old.onerror=old.onclose=null;try{old.close();}catch(e){}}
    derivSymbol=novoSymbol;
    ultimoM1=[];ultimoM5=[];derivLiveCandle=null;ultimaVelaM1Analisada=null;
    ["m1","m5"].forEach(id=>{const el=document.getElementById(id);if(el)el.value="";});
    const setText=(id,value)=>{const el=document.getElementById(id);if(el)el.textContent=value;};
    setText("assetCurrent","Ativo selecionado: "+DERIV_ASSETS[novoSymbol]+" — "+novoSymbol);
    setText("ultimaAtualizacao","Última atualização: --");setText("testeM1","Velas M1: --");setText("testeM5","Velas M5: --");
    setText("signal","AGUARDANDO DADOS DO NOVO ATIVO");setText("details","Histórico anterior limpo. Aguardando novas velas M1/M5.");
    setText("historico","Nenhuma análise realizada para este ativo.");setText("testeStatus","Aguardando histórico do ativo selecionado...");
    setText("ema9","--");setText("ema21","--");setText("rsi","--");setText("trend","--");setText("lateral","Mercado lateral: --");
    setText("apiStatus","ATIVO ALTERADO — AGUARDANDO CONEXÃO");
    if(reconectar)conectarDeriv(true);
}

function construirM5(velas){
    const grupos = new Map();
    const ordenadas = [...velas].sort((a,b)=>Date.parse(a.openTime)-Date.parse(b.openTime));
    ordenadas.forEach(v=>{
        const horario = Date.parse(v.openTime);
        if(!Number.isFinite(horario)) return;
        const inicio = Math.floor(horario/300000)*300000;
        if(!grupos.has(inicio)) grupos.set(inicio,[]);
        grupos.get(inicio).push(v);
    });
    const resultado = [];
    [...grupos.keys()].sort((a,b)=>a-b).forEach(inicio=>{
        const grupo = grupos.get(inicio).sort((a,b)=>Date.parse(a.openTime)-Date.parse(b.openTime));
        if(grupo.length !== 5) return;
        const horarios = grupo.map(v=>Date.parse(v.openTime));
        const consecutivas = horarios.every((h,i)=>i===0 || h-horarios[i-1]===60000);
        const mesmoIntervalo = horarios.every(h=>Math.floor(h/300000)*300000===inicio);
        if(!consecutivas || !mesmoIntervalo) return;
        resultado.push({openTime:new Date(inicio).toISOString(),open:grupo[0].open,
            high:Math.max(...grupo.map(v=>v.high)),low:Math.min(...grupo.map(v=>v.low)),close:grupo[4].close});
    });
    return resultado;
}

function converterCandleDeriv(c){
    // open_time é o início fixo da vela. epoch pode mudar a cada tick de 1 segundo.
    const epoch = Number(c.open_time ?? c.epoch);
    const open = Number(c.open), high = Number(c.high), low = Number(c.low), close = Number(c.close);
    if(!Number.isFinite(epoch) || ![open,high,low,close].every(Number.isFinite) || high<low) return null;
    return {openTime:new Date(epoch*1000).toISOString(),open,high,low,close,volume:0,tickVolume:0};
}

function atualizarPainelDeriv(){
    ultimoM1.sort((a,b)=>Date.parse(a.openTime)-Date.parse(b.openTime));
    const unicas = new Map();
    ultimoM1.forEach(v=>unicas.set(v.openTime,v));
    ultimoM1 = [...unicas.values()].slice(-300);
    ultimoM5 = construirM5(ultimoM1);
    document.getElementById("m1").value = JSON.stringify(ultimoM1);
    document.getElementById("m5").value = JSON.stringify(ultimoM5);
    document.getElementById("ultimaAtualizacao").textContent = "Última atualização: "+new Date().toLocaleTimeString("pt-BR");
    document.getElementById("testeM1").textContent = "Velas M1 recebidas: "+ultimoM1.length;
    document.getElementById("testeM5").textContent = "Velas M5 completas: "+ultimoM5.length;
    if(ultimoM1.length>=22 && ultimoM5.length>=22){
        document.getElementById("testeStatus").textContent = "COTAÇÕES REAIS DA DERIV RECEBIDAS";
        document.getElementById("testeStatus").className = "ok";
        const ultimaFechada = ultimoM1[ultimoM1.length-1].openTime;
        // A análise e a contagem só avançam quando uma nova vela M1 fecha (60 segundos).
        if(ultimaFechada !== ultimaVelaM1Analisada){
            ultimaVelaM1Analisada = ultimaFechada;
            processarSinalAutomatico = true;
            try { analisar(); } finally { processarSinalAutomatico = false; }
        }
    } else {
        document.getElementById("signal").textContent = "AGUARDANDO HISTÓRICO SUFICIENTE";
        document.getElementById("details").textContent = "M1: "+ultimoM1.length+"/22 | M5: "+ultimoM5.length+"/22. Aguardando mais velas.";
    }
}

function agendarReconexaoDeriv(){
    if(!reconexaoAtiva || document.hidden || derivReconnectTimer) return;
    derivReconnectTimer = setTimeout(()=>{
        derivReconnectTimer = null;
        if(!reconexaoAtiva) return;
        if(!navigator.onLine){
            document.getElementById("apiStatus").textContent = "SEM INTERNET — AGUARDANDO REDE PARA RECONECTAR";
            agendarReconexaoDeriv();
            return;
        }
        conectarDeriv(true);
    }, atrasoReconexao);
    atrasoReconexao = Math.min(atrasoReconexao * 2, 30000);
}

function conectarDeriv(automatico=false){
    if(!automatico){
        reconexaoAtiva = true;
        try{localStorage.setItem(DERIV_AUTO_KEY, "1");}catch(e){}
        atrasoReconexao = 1500;
    }
    if(derivReconnectTimer){ clearTimeout(derivReconnectTimer); derivReconnectTimer=null; }
    if(derivSocket){
        const anterior = derivSocket;
        derivSocket = null;
        anterior.onopen = anterior.onmessage = anterior.onerror = anterior.onclose = null;
        try{ anterior.close(); }catch(e){}
    }
    document.getElementById("apiStatus").textContent = automatico ? "RECONECTANDO À DERIV..." : "CONECTANDO À DERIV...";
    document.getElementById("apiStatus").className = "";
    try{
        derivSocket = new WebSocket(DERIV_WS_URL);
        const socketAtual = derivSocket;
        derivSocket.onopen = ()=>{
            if(socketAtual !== derivSocket) return;
            atrasoReconexao = 1500;
            document.getElementById("apiStatus").textContent = "CONECTADA — SOLICITANDO VELAS M1";
            document.getElementById("apiStatus").className = "ok";
            derivSocket.send(JSON.stringify({ticks_history:derivSymbol,count:300,end:"latest",style:"candles",granularity:60,subscribe:1,req_id:derivReqId++}));
        };
        derivSocket.onmessage = (evento)=>{
            if(socketAtual !== derivSocket) return;
            let dados;
            try{ dados=JSON.parse(evento.data); }catch(e){ return; }
            if(dados.error){
                document.getElementById("apiStatus").textContent = "ERRO DERIV: "+dados.error.message;
                document.getElementById("apiStatus").className = "erro";
                return;
            }
            // A resposta padrão de ticks_history da Deriv chega como msg_type "candles"
            // e traz o array em dados.candles. Mantemos compatibilidade com o formato history.
            const historicoRecebido = Array.isArray(dados.candles)
                ? dados.candles
                : (dados.history && Array.isArray(dados.history.candles) ? dados.history.candles : null);
            if((dados.msg_type === "candles" || dados.msg_type === "history" || historicoRecebido) && historicoRecebido){
                ultimoM1 = historicoRecebido.map(converterCandleDeriv).filter(v=>v && Date.parse(v.openTime)+60000<=Date.now());
                derivLiveCandle = null;
                ultimaVelaM1Analisada = null;
                atualizarPainelDeriv();
                document.getElementById("apiStatus").textContent = "DERIV CONECTADA — HISTÓRICO RECEBIDO ("+ultimoM1.length+" VELAS M1)";
                document.getElementById("apiStatus").className = "ok";
            }
            if(dados.msg_type === "ohlc" && dados.ohlc){
                const candle = converterCandleDeriv(dados.ohlc);
                if(candle){
                    // A vela que acabou de ser substituída por uma nova é considerada fechada.
                    if(derivLiveCandle && Date.parse(candle.openTime)>Date.parse(derivLiveCandle.openTime)){
                        const idx=ultimoM1.findIndex(v=>v.openTime===derivLiveCandle.openTime);
                        if(idx>=0) ultimoM1[idx]=derivLiveCandle; else ultimoM1.push(derivLiveCandle);
                    }
                    derivLiveCandle=candle;
                    atualizarPainelDeriv();
                    document.getElementById("apiStatus").textContent = "DERIV CONECTADA — COTAÇÕES AO VIVO";
                    document.getElementById("apiStatus").className = "ok";
                }
            }
        };
        derivSocket.onerror = ()=>{
            if(socketAtual !== derivSocket) return;
            document.getElementById("apiStatus").textContent = "ERRO NA CONEXÃO — TENTANDO RECONECTAR";
            document.getElementById("apiStatus").className = "erro";
            try{ socketAtual.close(); }catch(e){}
        };
        derivSocket.onclose = ()=>{
            if(socketAtual !== derivSocket) return;
            derivSocket = null;
            if(!reconexaoAtiva) return;
            document.getElementById("apiStatus").textContent = "CONEXÃO ENCERRADA — RECONECTANDO AUTOMATICAMENTE";
            agendarReconexaoDeriv();
        };
    }catch(erro){
        document.getElementById("apiStatus").textContent = "ERRO: "+erro.message;
        document.getElementById("apiStatus").className = "erro";
        agendarReconexaoDeriv();
    }
}

function desconectarDeriv(){
    if(typeof roboAtivo !== "undefined" && roboAtivo) pararRoboDemo("Dados públicos desconectados; robô pausado.");
    reconexaoAtiva = false;
    try{localStorage.removeItem(DERIV_AUTO_KEY);}catch(e){}
    atrasoReconexao = 1500;
    if(derivReconnectTimer){clearTimeout(derivReconnectTimer);derivReconnectTimer=null;}
    if(derivSocket){
        const anterior = derivSocket;
        derivSocket = null;
        anterior.onopen = anterior.onmessage = anterior.onerror = anterior.onclose = null;
        try{anterior.close();}catch(e){}
    }
    const el=document.getElementById("apiStatus");
    if(el) el.textContent="CONEXÃO PARADA";
}

// O Chrome pode suspender a página e derrubar o WebSocket em segundo plano.
// Ao voltar para a aba, força uma conexão nova e recupera o histórico M1 mais recente.
function reconectarAoRetornar(){
    if(!reconexaoAtiva || document.hidden) return;
    if(!navigator.onLine){
        document.getElementById("apiStatus").textContent = "SEM INTERNET — AGUARDANDO REDE";
        return;
    }
    conectarDeriv(true);
}
document.addEventListener("visibilitychange", ()=>{
    if(!document.hidden) reconectarAoRetornar();
});
window.addEventListener("pageshow", reconectarAoRetornar);
window.addEventListener("online", reconectarAoRetornar);

/* INDICADORES */
function emaSeries(valores,periodo){
    const resultado = [];
    const k = 2/(periodo+1);
    let anterior = valores[0];
    for(let i=0;i<valores.length;i++){
        if(i===0) anterior = valores[i];
        else anterior = valores[i]*k + anterior*(1-k);
        resultado.push(anterior);
    }
    return resultado;
}

function rsiSeries(valores,periodo=14){
    const resultado = Array(valores.length).fill(null);
    if(valores.length<=periodo) return resultado;
    let ganhos=0, perdas=0;
    for(let i=1;i<=periodo;i++){
        const dif=valores[i]-valores[i-1];
        if(dif>0) ganhos+=dif;
        else perdas-=dif;
    }
    let ganhoMedio=ganhos/periodo;
    let perdaMedia=perdas/periodo;
    function calcularRSI(){
        if(perdaMedia===0) return ganhoMedio===0 ? 50 : 100;
        const rs=ganhoMedio/perdaMedia;
        return 100-(100/(1+rs));
    }
    resultado[periodo]=calcularRSI();
    for(let i=periodo+1;i<valores.length;i++){
        const dif=valores[i]-valores[i-1];
        ganhoMedio=(ganhoMedio*(periodo-1)+Math.max(dif,0))/periodo;
        perdaMedia=(perdaMedia*(periodo-1)+Math.max(-dif,0))/periodo;
        resultado[i]=calcularRSI();
    }
    return resultado;
}

function validarVelas(velas){
    if(!Array.isArray(velas) || velas.length<22) return false;
    return velas.every(v=>v && ["open","high","low","close"].every(k=>Number.isFinite(Number(v[k]))));
}

/* TESTE SIMULADO */
function gerarVelas(preco,quantidade,variacao){
    const velas=[];
    for(let i=0;i<quantidade;i++){
        const abertura=preco;
        const fechamento=abertura+variacao;
        velas.push({
            open:Number(abertura.toFixed(6)),
            high:Number((Math.max(abertura,fechamento)+0.00010).toFixed(6)),
            low:Number((Math.min(abertura,fechamento)-0.00010).toFixed(6)),
            close:Number(fechamento.toFixed(6))
        });
        preco=fechamento;
    }
    return velas;
}

function carregarTeste(){
    try{
        desconectarDeriv();
        const base=Math.floor(Date.now()/60000)*60000-300*60000;
        const m1=gerarVelas(1.100000,300,0.000002).map((v,i)=>({
            ...v,openTime:new Date(base+i*60000).toISOString()
        }));
        const m5=construirM5(m1);
        document.getElementById("m1").value=JSON.stringify(m1);
        document.getElementById("m5").value=JSON.stringify(m5);
        document.getElementById("testeStatus").textContent="TESTE SIMULADO — NÃO SÃO DADOS REAIS";
        document.getElementById("testeStatus").className="ok";
        document.getElementById("testeM1").textContent="Velas M1: "+m1.length;
        document.getElementById("testeM5").textContent="Velas M5: "+m5.length;
        document.getElementById("status").textContent="DADOS DE TESTE CARREGADOS";
        analisar();
    }catch(erro){
        document.getElementById("testeStatus").textContent="ERRO: "+erro.message;
    }
}

/*
REPRODUÇÃO DAS REGRAS ENVIADAS:
- Para cada vela M1, usa somente a última M5 que já estaria fechada
  no horário de fechamento daquela M1.
- Não aplica a tendência M5 mais recente retroativamente a todo o histórico.
- Contadores originais: 3 velas; módulo estratégico separado: 5 velas.
*/
function analisar(){
    try{
        const m1=JSON.parse(document.getElementById("m1").value);
        const m5=JSON.parse(document.getElementById("m5").value);
        if(!validarVelas(m1)||!validarVelas(m5)){
            throw new Error("Insira pelo menos 22 velas válidas em M1 e M5.");
        }

        m1.sort((a,b)=>Date.parse(a.openTime||0)-Date.parse(b.openTime||0));
        m5.sort((a,b)=>Date.parse(a.openTime||0)-Date.parse(b.openTime||0));

        const fechamentos=m1.map(v=>Number(v.close));
        const fechamentos5=m5.map(v=>Number(v.close));
        const e9=emaSeries(fechamentos,9);
        const e21=emaSeries(fechamentos,21);
        const rsi=rsiSeries(fechamentos,14);
        const e9m5=emaSeries(fechamentos5,9);
        const e21m5=emaSeries(fechamentos5,21);
        const temposM5=m5.map(v=>Date.parse(v.openTime));

        function contextoM5(tempoFechamentoM1){
            let idx=-1;
            for(let j=0;j<temposM5.length;j++){
                if(temposM5[j]+300000<=tempoFechamentoM1) idx=j;
                else break;
            }
            if(idx<3) return {valido:false,tendenciaCall:false,tendenciaPut:false,lateral:false,idx};
            const idade=tempoFechamentoM1-(temposM5[idx]+300000);
            if(idade>300000) return {valido:false,tendenciaCall:false,tendenciaPut:false,lateral:false,idx};
            const fechamento5=fechamentos5[idx];
            const tendenciaCall=fechamento5>e21m5[idx] && e21m5[idx]>e21m5[idx-1];
            const tendenciaPut=fechamento5<e21m5[idx] && e21m5[idx]<e21m5[idx-1];
            const distanciaMedias=Math.abs(e9m5[idx]-e21m5[idx]);
            const inclinacaoEma=Math.abs(e21m5[idx]-e21m5[idx-2]);
            const lateral=distanciaMedias<fechamento5*0.00035 &&
                          inclinacaoEma<fechamento5*0.00025;
            return {valido:true,tendenciaCall,tendenciaPut,lateral,idx};
        }

        let callRestante=0,putRestante=0,novoCallRestante=0,novoPutRestante=0;
        const sinais=[];
        let contextoAtual=null;

        for(let i=0;i<m1.length;i++){
            if(rsi[i]===null) continue;
            const tempoM1=Date.parse(m1[i].openTime);
            const contexto=Number.isFinite(tempoM1)
                ? contextoM5(tempoM1+60000)
                : {valido:false,tendenciaCall:false,tendenciaPut:false,lateral:false};
            contextoAtual=contexto;

            const abertura=Number(m1[i].open);
            const fechamento=Number(m1[i].close);
            const tendenciaCall=contexto.valido && contexto.tendenciaCall;
            const tendenciaPut=contexto.valido && contexto.tendenciaPut;
            const mercadoLateral=contexto.valido && contexto.lateral;

            const callForte=tendenciaCall && fechamento>abertura &&
                fechamento>e9[i] && e9[i]>e21[i] && rsi[i]>52;
            const putForte=tendenciaPut && fechamento<abertura &&
                fechamento<e9[i] && e9[i]<e21[i] && rsi[i]<48;

            const preCallBruto=tendenciaCall && e9[i]>e21[i] &&
                rsi[i]>=45 && rsi[i]<=52 && !callForte;
            const prePutBruto=tendenciaPut && e9[i]<e21[i] &&
                rsi[i]>=48 && rsi[i]<=55 && !putForte;

            const preCall=preCallBruto && callRestante<=0;
            const prePut=prePutBruto && putRestante<=0;
            if(preCall) callRestante=3;
            else if(callRestante>0) callRestante--;
            if(prePut) putRestante=3;
            else if(putRestante>0) putRestante--;

            const novoPrePutBruto=tendenciaPut && !mercadoLateral &&
                e9[i]<e21[i] && fechamento<e21[i] &&
                fechamento>abertura && rsi[i]>40 && rsi[i]<55 && !putForte;
            const novoPreCallBruto=tendenciaCall && !mercadoLateral &&
                e9[i]>e21[i] && fechamento>e21[i] &&
                fechamento<abertura && rsi[i]>45 && rsi[i]<60 && !callForte;

            const novoPreCall=novoPreCallBruto && novoCallRestante<=0;
            const novoPrePut=novoPrePutBruto && novoPutRestante<=0;
            if(novoPreCall) novoCallRestante=5;
            else if(novoCallRestante>0) novoCallRestante--;
            if(novoPrePut) novoPutRestante=5;
            else if(novoPutRestante>0) novoPutRestante--;

            if(callForte) sinais.push({tipo:"CALL CONFIRMADO",classe:"verde",vela:i+1});
            if(putForte) sinais.push({tipo:"PUT CONFIRMADO",classe:"vermelho",vela:i+1});
            if(preCall) sinais.push({tipo:"PRÉ-CALL ORIGINAL",classe:"azul",vela:i+1});
            if(prePut) sinais.push({tipo:"PRÉ-PUT ORIGINAL",classe:"roxo",vela:i+1});
            if(novoPreCall) sinais.push({tipo:"PRÉ-CALL ESTRATÉGICO",classe:"verde",vela:i+1});
            if(novoPrePut) sinais.push({tipo:"PRÉ-PUT ESTRATÉGICO",classe:"vermelho",vela:i+1});
        }

        const ultimo=m1.length-1;
        document.getElementById("ema9").textContent=e9[ultimo].toFixed(6);
        document.getElementById("ema21").textContent=e21[ultimo].toFixed(6);
        document.getElementById("rsi").textContent=rsi[ultimo]===null?"--":rsi[ultimo].toFixed(2);

        const contextoFinal=Number.isFinite(Date.parse(m1[ultimo].openTime))
            ? contextoM5(Date.parse(m1[ultimo].openTime)+60000)
            : contextoAtual;

        document.getElementById("trend").textContent=
            contextoFinal && contextoFinal.valido
                ? contextoFinal.tendenciaCall?"TENDÊNCIA DE ALTA":
                  contextoFinal.tendenciaPut?"TENDÊNCIA DE BAIXA":"M5 SEM DIREÇÃO"
                : "M5 SEM CONTEXTO VÁLIDO";
        document.getElementById("lateral").textContent=
            "Mercado lateral: "+
            (contextoFinal && contextoFinal.valido
                ? contextoFinal.lateral?"SIM":"NÃO"
                : "SEM DADOS SUFICIENTES");

        const sinaisAtuais=sinais.filter(s=>s.vela===m1.length);
        if(processarSinalAutomatico) receberPreAlertas(sinaisAtuais, m1[ultimo]);
        const central=document.getElementById("signal");
        const detalhes=document.getElementById("details");
        if(sinaisAtuais.length){
            central.textContent="SINAL IDENTIFICADO";
            central.className="ok";
            detalhes.innerHTML=sinaisAtuais.map(s=>
                '<div class="item '+s.classe+'"><b>'+s.tipo+'</b></div>'
            ).join("");
        }else{
            central.textContent="AGUARDANDO SINAL";
            central.className="";
            detalhes.textContent="Nenhum sinal identificado na última vela M1.";
        }

        const historico=document.getElementById("historico");
        if(sinais.length){
            historico.innerHTML=sinais.slice(-20).reverse().map(s=>
                '<div class="item '+s.classe+'"><b>'+s.tipo+'</b> - Vela M1 '+s.vela+'</div>'
            ).join("");
        }else{
            historico.textContent="Nenhum sinal encontrado nas velas analisadas.";
        }
        document.getElementById("status").textContent="ANÁLISE CONCLUÍDA";
    }catch(erro){
        document.getElementById("signal").textContent="ERRO NA ANÁLISE";
        document.getElementById("details").textContent=erro.message;
        document.getElementById("status").textContent="VERIFICAR DADOS";
    }
}

/* EXECUÇÃO AUTOMÁTICA DEMO — ORDENS VIA BACKEND SEGURO */
const EXNOVA_BACKEND_URL = "https://exnova-robo-v18.onrender.com";
const STAKE_MIN = 0.35;
const MAX_GALES_LIMIT = 15;
const AUTO_STORAGE_KEY = "exnova_v18_auto_demo_state";
const SERVER_KEY_STORAGE = "exnova_v18_user_session";
let currentUser = null;
const AUTO_CONFIG_STORAGE = "exnova_v18_auto_config";
let serverKey = "";
let backendSocket = null;
let backendSessionToken = "";
let backendValidated = false;
let backendReady = false;
let roboAtivo = false;
let propostaPendente = false;
let compraPendente = false;
let contratoAtivo = false;
let contratoIdAtivo = null;
let reqAutoId = 5000;
let direcaoAtual = null;
let ultimaVelaSinalProcessada = null;
let timerEntrada = null;
let estadoAuto = carregarEstadoAuto();

function lerConfigAuto(){
    const inicial = Number(document.getElementById("stakeInicial")?.value);
    const meta = Number(document.getElementById("metaDiaria")?.value);
    const multiplicador = Number(document.getElementById("multiplicadorGale")?.value);
    const maxGales = Number(document.getElementById("maxGales")?.value);
    const stopWinAtivo = document.getElementById("stopWinAtivo")?.checked === true;
    const stopWin = Number(document.getElementById("stopWinValor")?.value);
    const stopLossAtivo = document.getElementById("stopLossAtivo")?.checked === true;
    const stopLoss = Number(document.getElementById("stopLossValor")?.value);
    return {inicial,meta,multiplicador,maxGales,stopWinAtivo,stopWin,stopLossAtivo,stopLoss};
}
function validarConfigAuto(c=lerConfigAuto()){
    return Number.isFinite(c.inicial)&&c.inicial>=STAKE_MIN&&
      Number.isFinite(c.meta)&&c.meta>0&&Number.isFinite(c.multiplicador)&&c.multiplicador>=1&&c.multiplicador<=10&&
      Number.isInteger(c.maxGales)&&c.maxGales>=0&&c.maxGales<=MAX_GALES_LIMIT&&
      (!c.stopWinAtivo||(Number.isFinite(c.stopWin)&&c.stopWin>0))&&
      (!c.stopLossAtivo||(Number.isFinite(c.stopLoss)&&c.stopLoss>0));
}
function salvarConfigAuto(){
    const c=lerConfigAuto();
    // Só substitui a última configuração válida; evita gravar campos vazios
    // durante a edição de valores numéricos.
    if(validarConfigAuto(c)){
      try{localStorage.setItem(AUTO_CONFIG_STORAGE,JSON.stringify({inicial:c.inicial,meta:c.meta,multiplicador:c.multiplicador,maxGales:c.maxGales,stopWinAtivo:c.stopWinAtivo,stopWin:c.stopWin,stopLossAtivo:c.stopLossAtivo,stopLoss:c.stopLoss}));}catch(e){}
    }
    atualizarPainelAuto();
}
function carregarConfigAuto(){
    try{
      const c=JSON.parse(localStorage.getItem(AUTO_CONFIG_STORAGE)||"null");
      if(c){
        if(Number.isFinite(Number(c.inicial))&&Number(c.inicial)>=STAKE_MIN)document.getElementById("stakeInicial").value=c.inicial;
        if(Number.isFinite(Number(c.meta))&&Number(c.meta)>0)document.getElementById("metaDiaria").value=c.meta;
        if(Number.isFinite(Number(c.multiplicador)))document.getElementById("multiplicadorGale").value=c.multiplicador;
        if(Number.isInteger(Number(c.maxGales)))document.getElementById("maxGales").value=c.maxGales;
        if(typeof c.stopWinAtivo==="boolean")document.getElementById("stopWinAtivo").checked=c.stopWinAtivo;
        if(Number.isFinite(Number(c.stopWin)))document.getElementById("stopWinValor").value=c.stopWin;
        if(typeof c.stopLossAtivo==="boolean")document.getElementById("stopLossAtivo").checked=c.stopLossAtivo;
        if(Number.isFinite(Number(c.stopLoss)))document.getElementById("stopLossValor").value=c.stopLoss;
      }
    }catch(e){}
    document.getElementById("stopWinValor").disabled=!document.getElementById("stopWinAtivo").checked;
    document.getElementById("stopLossValor").disabled=!document.getElementById("stopLossAtivo").checked;
}
function chaveDiaAuto(){const d=new Date();return d.getFullYear()+"-"+String(d.getMonth()+1).padStart(2,"0")+"-"+String(d.getDate()).padStart(2,"0");}
function estadoAutoInicial(){return {dia:chaveDiaAuto(),operacoes:0,gale:0,lucroLiquido:0,sequenciaAtiva:false,aguardando:false,travado:false,motivo:"",historico:[]};}
function carregarEstadoAuto(){try{const x=JSON.parse(localStorage.getItem(AUTO_STORAGE_KEY)||"null");if(x&&x.dia===chaveDiaAuto())return {...estadoAutoInicial(),...x};}catch(e){}return estadoAutoInicial();}
function salvarEstadoAuto(){try{localStorage.setItem(AUTO_STORAGE_KEY,JSON.stringify(estadoAuto));}catch(e){}}
function dinheiroAuto(v){return "US$ "+Number(v||0).toFixed(2);}
function stakeDaEtapa(){const c=lerConfigAuto();return Number((c.inicial*Math.pow(c.multiplicador,estadoAuto.gale)).toFixed(2));}
function logAuto(msg){estadoAuto.historico.unshift(new Date().toLocaleTimeString("pt-BR")+" — "+msg);estadoAuto.historico=estadoAuto.historico.slice(0,25);salvarEstadoAuto();atualizarPainelAuto();}
function atualizarPainelAuto(){
    const status=document.getElementById("autoStatus");if(!status)return;
    const stake=stakeDaEtapa();
    const cfg=lerConfigAuto();
    status.textContent=estadoAuto.travado?"ROBÔ BLOQUEADO: "+estadoAuto.motivo:contratoAtivo?"OPERAÇÃO DEMO ABERTA — aguardando resultado":propostaPendente||compraPendente?"ORDEM DEMO EM PROCESSAMENTO — aguardando confirmação":roboAtivo?"ROBÔ ATIVO — monitorando pré-alertas M1":estadoAuto.aguardando?"AGUARDANDO NOVO PRÉ-ALERTA APÓS RESULTADO ZERO":"ROBÔ DESLIGADO";
    status.className=estadoAuto.travado?"erro":roboAtivo?"ok":"azul";
    document.getElementById("autoProxima").textContent="Próxima entrada: "+dinheiroAuto(stake)+" ("+(estadoAuto.gale===0?"inicial":estadoAuto.gale+"º Gale")+")";
    document.getElementById("autoResumo").textContent="Operações: "+estadoAuto.operacoes+" | Gales: "+estadoAuto.gale+"/"+(Number.isInteger(cfg.maxGales)?cfg.maxGales:"--")+" | Resultado líquido: "+dinheiroAuto(estadoAuto.lucroLiquido)+" / Meta: "+dinheiroAuto(cfg.meta);
    document.getElementById("autoDirecao").textContent="Última direção: "+(direcaoAtual||"--");
    document.getElementById("autoHistorico").innerHTML=estadoAuto.historico.map(x=>'<div class="item">'+x.replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]))+'</div>').join("")||"Nenhuma operação registrada.";
    document.getElementById("btnIniciarAuto").disabled=roboAtivo||estadoAuto.travado||!backendValidated||contratoAtivo||propostaPendente||compraPendente;
    document.getElementById("btnPararAuto").disabled=!roboAtivo;
    const configBloqueada=roboAtivo||contratoAtivo||propostaPendente||compraPendente;
    ["stakeInicial","metaDiaria","multiplicadorGale","maxGales","stopWinAtivo","stopWinValor","stopLossAtivo","stopLossValor"].forEach(id=>{const el=document.getElementById(id);if(el)el.disabled=configBloqueada||(id==="stopWinValor"&&!lerConfigAuto().stopWinAtivo)||(id==="stopLossValor"&&!lerConfigAuto().stopLossAtivo);});
    salvarEstadoAuto();
}
function guardarChaveServidor(key){
    const lembrar=document.getElementById("rememberSession")?.checked;
    try{if(lembrar&&key)localStorage.setItem(SERVER_KEY_STORAGE,key);else localStorage.removeItem(SERVER_KEY_STORAGE);}catch(e){setAuthMessage("Não foi possível salvar a preferência neste navegador.",true);}
}
function setAuthMessage(message,error=false){const el=document.getElementById("authMessage");if(el){el.textContent=message;el.className=error?"erro":"ok";}}
function mostrarCadastro(show){
    document.getElementById("registerFields").style.display=show?"block":"none";
    document.getElementById("btnLogin").style.display=show?"none":"block";
    document.getElementById("btnShowRegister").style.display=show?"none":"block";
    document.getElementById("btnRegister").style.display=show?"block":"none";
    document.getElementById("btnBackLogin").style.display=show?"block":"none";
    setAuthMessage(show?"Informe seus dados e um código de ativação válido.":"Entre com sua conta para continuar.");
}
function atualizarUsuarioUI(){
    const logged=!!currentUser;
    document.getElementById("authEmail").disabled=logged;
    document.getElementById("authPassword").style.display=logged?"none":"block";
    document.getElementById("registerFields").style.display="none";
    document.getElementById("btnLogin").style.display=logged?"none":"block";
    document.getElementById("btnShowRegister").style.display=logged?"none":"block";
    document.getElementById("btnRegister").style.display="none";
    document.getElementById("btnBackLogin").style.display="none";
    document.getElementById("rememberSession").parentElement.style.display=logged?"none":"flex";
    document.getElementById("btnLogout").style.display=logged?"block":"none";
    const info=document.getElementById("authUserInfo");
    info.style.display=logged?"block":"none";
    info.textContent=logged?`Conectado: ${currentUser.name||currentUser.email} | Plano: ${currentUser.plan} | Perfil: ${currentUser.role}`:"";
    if(logged)document.getElementById("authEmail").value=currentUser.email;
}
async function autenticarUsuario(action){
    const body={email:document.getElementById("authEmail").value.trim(),password:document.getElementById("authPassword").value};
    if(action==="register"){
        body.name=document.getElementById("authName").value.trim();
        body.activationCode=document.getElementById("activationCode").value.trim().toUpperCase();
    }
    setAuthMessage(action==="register"?"Criando conta...":"Entrando...");
    try{
        const r=await fetch(EXNOVA_BACKEND_URL+"/api/auth/"+action,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body),cache:"no-store"});
        const d=await r.json();if(!r.ok||!d.ok||!d.token||!d.user)throw new Error(d.error||"Não foi possível autenticar.");
        serverKey=d.token;currentUser=d.user;backendValidated=false;guardarChaveServidor(serverKey);atualizarUsuarioUI();
        document.getElementById("authPassword").value="";
        setAuthMessage("Autenticação concluída. Agora teste o servidor.");
        await testarBackend(true);
    }catch(e){setAuthMessage(e.message,true);}
}
async function restaurarSessaoUsuario(){
    try{
        const saved=localStorage.getItem(SERVER_KEY_STORAGE);if(!saved)return;
        const r=await fetch(EXNOVA_BACKEND_URL+"/api/auth/me",{headers:{Authorization:"Bearer "+saved},cache:"no-store"});
        const d=await r.json();if(!r.ok||!d.ok||!d.user){localStorage.removeItem(SERVER_KEY_STORAGE);return;}
        serverKey=saved;currentUser=d.user;atualizarUsuarioUI();setAuthMessage("Sessão restaurada.");
        await testarBackend(true);
    }catch(e){setAuthMessage("Não foi possível restaurar a sessão. Entre novamente.",true);}
}
async function encerrarSessaoUsuario(){
    try{if(serverKey)await fetch(EXNOVA_BACKEND_URL+"/api/auth/logout",{method:"POST",headers:{Authorization:"Bearer "+serverKey},cache:"no-store"});}catch(_){}
    serverKey="";currentUser=null;backendValidated=false;statusMotorServidor=null;
    try{localStorage.removeItem(SERVER_KEY_STORAGE);}catch(_){}
    atualizarUsuarioUI();atualizarBackendStatus("SESSÃO ENCERRADA",true);
    document.getElementById("backendConta").textContent="Conta: ainda não validada.";
    atualizarPainelAuto();
}
async function conectarContaDerivOAuth(){
    if(!serverKey||!currentUser){setAuthMessage('Entre na sua conta Exnova antes de conectar a Deriv.',true);return;}
    const status=document.getElementById('derivOAuthStatus');
    try{
        status.textContent='Preparando autorização segura...';
        const r=await fetch(EXNOVA_BACKEND_URL+'/api/deriv/oauth/start',{method:'POST',headers:{'Content-Type':'application/json',Authorization:'Bearer '+serverKey},body:JSON.stringify({}),cache:'no-store'});
        const d=await r.json();if(!r.ok||!d.ok||!d.authUrl)throw new Error(d.error||'Não foi possível iniciar OAuth.');
        window.location.assign(d.authUrl);
    }catch(e){status.textContent='Falha na conexão: '+e.message;}
}
async function verificarConexaoDerivOAuth(){
    if(!serverKey)return false;
    try{
        const r=await fetch(EXNOVA_BACKEND_URL+'/api/deriv/oauth/status',{headers:{Authorization:'Bearer '+serverKey},cache:'no-store'});
        const d=await r.json();const el=document.getElementById('derivOAuthStatus');
        if(el)el.textContent=d.connected?'Conta Deriv: AUTORIZADA — token protegido no servidor.':'Conta Deriv: ainda não conectada ou autorização expirada.';
        return !!d.connected;
    }catch(e){return false;}
}
async function testarBackend(silencioso=false){
    const mode=(document.getElementById("accountMode")?.value||"DEMO").toUpperCase();
    if(!serverKey||!currentUser){if(!silencioso)setAuthMessage("Faça login antes de testar o servidor.",true);return false;}
    if(!silencioso)atualizarBackendStatus("TESTANDO BACKEND...");
    try{
        const r=await fetch(EXNOVA_BACKEND_URL+"/health",{cache:"no-store"});
        const d=await r.json();if(!r.ok||d.status!=="online"||d.mode!=="OAUTH-PER-USER")throw new Error("Backend indisponível ou versão incompatível.");
        const oauthConnected=await verificarConexaoDerivOAuth();
        if(!oauthConnected)throw new Error("Conecte sua própria conta Deriv pelo botão OAuth antes de validar DEMO/REAL.");
        const a=await fetch(EXNOVA_BACKEND_URL+"/api/deriv/accounts",{method:"POST",headers:{"Content-Type":"application/json",Authorization:"Bearer "+serverKey},body:JSON.stringify({mode}),cache:"no-store"});
        const ad=await a.json();if(!a.ok||!ad.ok||!ad.account||String(ad.account.accountType||ad.account.account_type).toLowerCase()!==mode.toLowerCase())throw new Error(ad.error||"Tipo de conta não confirmado pelo servidor.");
        backendValidated=true;guardarChaveServidor(serverKey);
        document.getElementById("backendConta").textContent="Conta "+mode+" validada: "+(ad.account.currency||"USD")+". Nenhuma ordem enviada.";
        atualizarBackendStatus("BACKEND ONLINE — CONTA "+mode+" VALIDADA");atualizarPainelAuto();return true;
    }catch(e){backendValidated=false;if(!silencioso)atualizarBackendStatus("FALHA: "+e.message,true);document.getElementById("backendConta").textContent="Conta não validada.";atualizarPainelAuto();return false;}
}
function atualizarBackendStatus(t,erro=false){const e=document.getElementById("backendStatus");if(e){e.textContent=t;e.className=erro?"erro":"ok";}}
async function iniciarRoboDemo(){
    alert("O início do robô é controlado pelo motor autenticado no servidor.");
}
function pararRoboDemo(motivo="Robô pausado."){
    roboAtivo=false;
    if(timerEntrada){clearTimeout(timerEntrada);timerEntrada=null;}
    // Não fecha o canal enquanto uma compra estiver em trânsito: precisamos descobrir
    // se a Deriv abriu o contrato e, se abriu, acompanhar o resultado até o fim.
    if(contratoAtivo||compraPendente||propostaPendente){
        logAuto(motivo+(contratoAtivo?" O contrato já aberto continuará sendo monitorado até encerrar.":compraPendente?" A compra está em trânsito; aguardando confirmação para não perder o acompanhamento.":" A proposta pendente será descartada sem enviar compra."));
        atualizarPainelAuto();return;
    }
    backendReady=false;
    if(backendSocket){const s=backendSocket;backendSocket=null;s.onclose=null;try{s.close();}catch(e){}}
    logAuto(motivo);atualizarPainelAuto();
}
function receberPreAlertas(sinais,candle){
    if(!roboAtivo||!backendReady||!candle)return;
    const tipos=new Set(sinais.map(s=>s.tipo));
    const call=tipos.has("PRÉ-CALL ORIGINAL")||tipos.has("PRÉ-CALL ESTRATÉGICO");
    const put=tipos.has("PRÉ-PUT ORIGINAL")||tipos.has("PRÉ-PUT ESTRATÉGICO");
    if(call===put)return; // nenhum sinal ou conflito CALL/PUT no mesmo candle
    const nova=call?"CALL":"PUT";
    const candleKey=candle.openTime||String(candle.close);
    if(candleKey===ultimaVelaSinalProcessada)return;
    ultimaVelaSinalProcessada=candleKey;
    direcaoAtual=nova;
    estadoAuto.aguardando=false;
    if(!estadoAuto.sequenciaAtiva){estadoAuto.sequenciaAtiva=true;estadoAuto.gale=0;estadoAuto.aguardando=false;}
    logAuto("PRÉ-ALERTA "+nova+" recebido. Direção definida para a próxima entrada/Gale.");
    if(!contratoAtivo&&!propostaPendente&&!compraPendente&&!estadoAuto.aguardando) agendarEntradaNaProximaM1(nova, candle);
}
function agendarEntradaNaProximaM1(direcao,candle=null){
    if(!roboAtivo||estadoAuto.travado||contratoAtivo||propostaPendente||compraPendente)return;
    if(timerEntrada)clearTimeout(timerEntrada);
    const stake=stakeDaEtapa();
    const proximaAbertura=candle&&Number.isFinite(Date.parse(candle.openTime))?Date.parse(candle.openTime)+60000:(Math.floor(Date.now()/60000)+1)*60000;
    const espera=Math.max(0,proximaAbertura-Date.now());
    timerEntrada=setTimeout(()=>{timerEntrada=null;if(roboAtivo&&direcaoAtual)solicitarProposta(direcaoAtual);},Math.max(100,espera));
    logAuto("Entrada "+direcao+" agendada para a próxima abertura M1 com stake "+dinheiroAuto(stake)+".");
}
function solicitarProposta(direcao){
    if(!roboAtivo||!backendReady||!backendSocket||backendSocket.readyState!==WebSocket.OPEN||!derivSocket||derivSocket.readyState!==WebSocket.OPEN||contratoAtivo||propostaPendente||compraPendente)return;
    const stake=stakeDaEtapa();
    propostaPendente=true;
    const req_id=reqAutoId++;
    backendSocket.send(JSON.stringify({proposal:1,amount:stake,basis:"stake",contract_type:direcao,currency:"USD",duration:1,duration_unit:"m",underlying_symbol:derivSymbol,req_id}));
    logAuto("Solicitando proposta "+direcao+" — "+dinheiroAuto(stake)+".");
}
function processarMensagemDeriv(d){
    if(d.error){
        const erro=d.error.message||"erro desconhecido";
        if(propostaPendente)propostaPendente=false;
        if(compraPendente)compraPendente=false;
        logAuto("Deriv/servidor recusou a solicitação: "+erro);
        if(!roboAtivo&&!contratoAtivo&&!propostaPendente&&!compraPendente&&backendSocket){const s=backendSocket;backendSocket=null;backendReady=false;s.onclose=null;try{s.close();}catch(_){}}
        atualizarPainelAuto();return;
    }
    if(d.msg_type==="proposal"&&d.proposal){
        if(!propostaPendente)return;
        propostaPendente=false;
        // Se o usuário parou enquanto a proposta estava em trânsito, não compra.
        if(!roboAtivo||!backendReady){logAuto("Proposta recebida após a pausa; descartada sem compra.");if(backendSocket&&!contratoAtivo){const s=backendSocket;backendSocket=null;backendReady=false;s.onclose=null;try{s.close();}catch(_){}}atualizarPainelAuto();return;}
        const p=d.proposal;
        if(!p.id||!Number.isFinite(Number(p.ask_price))||Number(p.ask_price)<STAKE_MIN){logAuto("Proposta recebida sem ID ou preço válido.");atualizarPainelAuto();return;}
        compraPendente=true;
        backendSocket.send(JSON.stringify({buy:p.id,price:Number(p.ask_price),req_id:reqAutoId++}));
        logAuto("Proposta válida recebida. Enviando compra exclusivamente DEMO.");atualizarPainelAuto();return;
    }
    if(d.msg_type==="buy"&&d.buy){
        compraPendente=false;
        const id=Number(d.buy.contract_id);
        if(!Number.isSafeInteger(id)||id<=0){logAuto("Resposta de compra sem contract_id válido. Robô pausado para segurança.");roboAtivo=false;backendReady=false;if(backendSocket){const s=backendSocket;backendSocket=null;s.onclose=null;try{s.close();}catch(_){}}atualizarPainelAuto();return;}
        contratoAtivo=true;contratoIdAtivo=id;estadoAuto.operacoes++;
        backendSocket.send(JSON.stringify({proposal_open_contract:1,contract_id:contratoIdAtivo,subscribe:1,req_id:reqAutoId++}));
        logAuto("ORDEM DEMO ABERTA: "+(direcaoAtual||"--")+" | contrato #"+contratoIdAtivo+" | stake "+dinheiroAuto(stakeDaEtapa())+".");
        atualizarPainelAuto();return;
    }
    if(d.msg_type==="proposal_open_contract"&&d.proposal_open_contract){
        const c=d.proposal_open_contract;
        const status=String(c.status||"").toLowerCase();
        if(!(c.is_sold||["sold","won","lost"].includes(status)))return;
        if(contratoIdAtivo&&Number(c.contract_id)!==contratoIdAtivo)return;
        contratoAtivo=false;contratoIdAtivo=null;
        const lucro=Number(c.profit||0);
        if(!Number.isFinite(lucro)){bloquearAuto("A Deriv retornou resultado inválido para o contrato.");return;}
        estadoAuto.lucroLiquido=Number((estadoAuto.lucroLiquido+lucro).toFixed(2));
        if(lucro>0){
            logAuto("WIN DEMO: resultado "+dinheiroAuto(lucro)+". Sequência encerrada; próximo ciclo volta ao inicial.");
            estadoAuto.gale=0;estadoAuto.sequenciaAtiva=false;estadoAuto.aguardando=false;
        }else if(lucro<0){
            logAuto("LOSS DEMO: resultado "+dinheiroAuto(lucro)+". Preparando próximo Gale com direção "+(direcaoAtual||"não definida")+".");
            const limiteGales=lerConfigAuto().maxGales;
            if(estadoAuto.gale>=limiteGales){bloquearAuto("Limite configurado de "+limiteGales+" Gales atingido após perda.");}
            else{estadoAuto.gale++;estadoAuto.aguardando=false;if(direcaoAtual&&roboAtivo)agendarEntradaNaProximaM1(direcaoAtual);}
        }else{
            logAuto("Resultado zero. Sequência mantida; aguardando novo pré-alerta para definir a próxima entrada.");
            estadoAuto.aguardando=true;
        }
        if(estadoAuto.lucroLiquido>=lerConfigAuto().meta)bloquearAuto("Meta diária líquida atingida.");
        if(!roboAtivo&&backendSocket){const s=backendSocket;backendSocket=null;backendReady=false;s.onclose=null;try{s.close();}catch(_){}}
        salvarEstadoAuto();atualizarPainelAuto();return;
    }
    if(d.msg_type==="balance"&&d.balance){document.getElementById("backendConta").textContent="DEMO conectada — saldo: "+d.balance.balance+" "+d.balance.currency;}
}
function bloquearAuto(motivo){estadoAuto.travado=true;estadoAuto.motivo=motivo;logAuto("ROBÔ BLOQUEADO: "+motivo);pararRoboDemo("Robô pausado por limite de segurança.");}
function reiniciarContadoresAuto(){if(!confirm("Zerar o resultado e histórico do robô para hoje? Faça isso somente sem contrato aberto."))return;if(contratoAtivo){alert("Existe contrato aberto. Aguarde o resultado antes de reiniciar.");return;}estadoAuto=estadoAutoInicial();direcaoAtual=null;ultimaVelaSinalProcessada=null;atualizarPainelAuto();}
function verificarDiaAuto(){if(estadoAuto.dia!==chaveDiaAuto()){estadoAuto=estadoAutoInicial();salvarEstadoAuto();}}
setInterval(()=>{verificarDiaAuto();atualizarPainelAuto();},30000);
carregarConfigAuto();
["stakeInicial","metaDiaria","multiplicadorGale","maxGales","stopWinAtivo","stopWinValor","stopLossAtivo","stopLossValor"].forEach(id=>{const el=document.getElementById(id);if(el){const salvar=()=>{if(id==="stopWinAtivo")document.getElementById("stopWinValor").disabled=!el.checked;if(id==="stopLossAtivo")document.getElementById("stopLossValor").disabled=!el.checked;salvarConfigAuto();};el.addEventListener("change",salvar);if(id==="stakeInicial"||id==="metaDiaria")el.addEventListener("input",salvar);}});
document.getElementById("rememberSession")?.addEventListener("change",()=>guardarChaveServidor(serverKey));
setTimeout(()=>restaurarSessaoUsuario(),150);
atualizarPainelAuto();
window.addEventListener("beforeunload", e=>{if(contratoAtivo){e.preventDefault();e.returnValue="Existe uma operação DEMO aberta. Aguarde o encerramento para não perder o acompanhamento.";}});

// Se o usuário já havia conectado antes, tenta retomar ao reabrir/recarregar o site.
try{
    if(localStorage.getItem(DERIV_AUTO_KEY) === "1"){
        reconexaoAtiva = true;
        conectarDeriv(true);
    }
}catch(e){}



/* MOTOR V18 NO SERVIDOR — o navegador passa a ser apenas painel/controle. */
let statusMotorServidor = null;
let timerStatusMotor = null;
receberPreAlertas = function(){ /* Execução é exclusiva do motor no Render. */ };

atualizarPainelAuto = function(){
  const st=statusMotorServidor||{};
  const running=st.running===true;
  const active=!!st.activeContractId;
  const status=document.getElementById('autoStatus');
  const cfg=lerConfigAuto();
  const dailyProfit=Number(st.dailyProfit||0);
  const dailyTarget=Number(st.dailyTarget??cfg.meta);
  const dailyReached=st.dailyTargetReached===true||(Number.isFinite(dailyTarget)&&dailyTarget>0&&dailyProfit>=dailyTarget);
  if(status){
    status.textContent=active?'OPERAÇÃO '+(st.mode||'DEMO')+' ABERTA — motor no servidor':running?'ROBÔ ATIVO '+(st.mode||'DEMO')+' NO SERVIDOR — monitorando M1':dailyReached?'META DIÁRIA ATINGIDA — novas operações bloqueadas hoje':'ROBÔ DESLIGADO NO SERVIDOR';
    status.className=running?'ok':dailyReached?'erro':'azul';
  }
  const gale=Number.isInteger(st.gale)?st.gale:0;
  const stakeLocal=Number((cfg.inicial*Math.pow(cfg.multiplicador,gale)).toFixed(2));
  const stakeServidor=st.nextStake!==null&&st.nextStake!==undefined&&Number.isFinite(Number(st.nextStake))?Number(st.nextStake):null;
  const fmt=v=>'US$ '+Number(v||0).toFixed(2);
  const set=(id,v)=>{const e=document.getElementById(id);if(e)e.textContent=v;};
  const busy=st.busy===true||st.starting===true||active||st.buyPending||st.buyUncertain||st.proposalPending;
  const stakeLabel=stakeServidor!==null?fmt(stakeServidor):busy?'aguardando sincronização do servidor':fmt(stakeLocal);
  set('autoSaldo','Saldo inicial da sessão: '+(st.initialBalance==null?'--':fmt(st.initialBalance))+' | Saldo atual: '+(st.balance==null?'--':fmt(st.balance)));
  set('autoProxima','Próxima entrada: '+stakeLabel+' ('+(gale===0?'inicial':gale+'º Gale')+')');
  set('autoResumo','Operações: '+Number(st.operations||0)+' | Gales: '+gale+'/'+Number(st.maxGales??cfg.maxGales)+' | Resultado líquido: '+fmt(st.profit)+' | Meta diária: '+fmt(dailyProfit)+' / '+fmt(dailyTarget));
  set('autoDirecao','Última direção: '+(st.lastDirection||st.direction||'--'));
  const hist=Array.isArray(st.history)?st.history:[];
  const h=document.getElementById('autoHistorico');
  if(h)h.innerHTML=hist.map(x=>'<div class="item">'+String(x).replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]))+'</div>').join('')||'Nenhuma operação registrada no servidor.';
  const start=document.getElementById('btnIniciarAuto');if(start)start.disabled=!backendValidated||running||busy||dailyReached;
  const stop=document.getElementById('btnPararAuto');if(stop)stop.disabled=!busy;
  ['stakeInicial','metaDiaria','multiplicadorGale','maxGales','stopWinAtivo','stopWinValor','stopLossAtivo','stopLossValor'].forEach(id=>{const e=document.getElementById(id);if(e)e.disabled=busy||(id==='stopWinValor'&&!cfg.stopWinAtivo)||(id==='stopLossValor'&&!cfg.stopLossAtivo);});
};

function headersServidor(){return {'Content-Type':'application/json','Authorization':'Bearer '+serverKey};}
async function consultarStatusMotor(silencioso=true){
  if(!serverKey||!currentUser)return false;
  try{
    const mode=(document.getElementById('accountMode')?.value||'DEMO').toUpperCase();
    const r=await fetch(EXNOVA_BACKEND_URL+'/api/robot/status?mode='+encodeURIComponent(mode),{headers:{'Authorization':'Bearer '+serverKey},cache:'no-store'});
    const d=await r.json();if(!r.ok||!d.ok)throw new Error(d.error||'Falha ao consultar motor.');
    statusMotorServidor=d.status||{};atualizarPainelAuto();return true;
  }catch(e){if(!silencioso)setAuthMessage(e.message,true);return false;}
}
async function iniciarRoboDemo(){
  if(!serverKey||!currentUser){setAuthMessage('Entre na sua conta Exnova antes de iniciar.',true);return;}
  if(!backendValidated){setAuthMessage('Valide primeiro o servidor e a conta Deriv.',true);return;}
  const mode=(document.getElementById('accountMode')?.value||'DEMO').toUpperCase();
  const cfg=lerConfigAuto();
  if(!validarConfigAuto(cfg)){setAuthMessage('Confira a configuração: stake mínima US$ 0,35, meta maior que zero, multiplicador 1–10 e Gales 0–15.',true);return;}
  const realConfirmation=document.getElementById('realConfirmation')?.value||'';
  if(mode==='REAL'&&realConfirmation!=='OPERAR REAL'){setAuthMessage('Para REAL, digite exatamente OPERAR REAL. Nenhuma operação foi iniciada.',true);return;}
  const btn=document.getElementById('btnIniciarAuto');if(btn)btn.disabled=true;
  setAuthMessage('Solicitando início do motor '+mode+' no servidor...');
  try{
    const body={mode,realConfirmation,config:{inicial:cfg.inicial,meta:cfg.meta,multiplicador:cfg.multiplicador,maxGales:cfg.maxGales,stopWinAtivo:cfg.stopWinAtivo,stopWin:cfg.stopWin,stopLossAtivo:cfg.stopLossAtivo,stopLoss:cfg.stopLoss},symbols:Object.keys(DERIV_ASSETS)};
    const r=await fetch(EXNOVA_BACKEND_URL+'/api/robot/start',{method:'POST',headers:headersServidor(),body:JSON.stringify(body),cache:'no-store'});
    const d=await r.json();if(!r.ok||!d.ok)throw new Error(d.error||'O servidor recusou iniciar o motor.');
    statusMotorServidor=d.status||null;setAuthMessage('Motor solicitado ao servidor. Aguardando confirmação de conexão dos ativos.');
    if(mode==='REAL')document.getElementById('realConfirmation').value='';
    await consultarStatusMotor(true);atualizarPainelAuto();
  }catch(e){setAuthMessage(e.message,true);await consultarStatusMotor(true);}
  finally{if(btn)btn.disabled=false;atualizarPainelAuto();}
}
async function pararRoboDemo(motivo='Parada solicitada pelo usuário.'){
  if(!serverKey||!currentUser){setAuthMessage('Entre na conta para comandar o motor.',true);return;}
  try{
    const r=await fetch(EXNOVA_BACKEND_URL+'/api/robot/stop',{method:'POST',headers:headersServidor(),body:JSON.stringify({reason:motivo}),cache:'no-store'});
    const d=await r.json();if(!r.ok||!d.ok)throw new Error(d.error||'Não foi possível solicitar a parada.');
    statusMotorServidor=d.status||null;setAuthMessage('Solicitação de parada enviada. Se houver contrato aberto, o servidor continuará acompanhando-o.');
    await consultarStatusMotor(true);
  }catch(e){setAuthMessage(e.message,true);}
  atualizarPainelAuto();
}
async function reiniciarContadoresAuto(){
  if(!serverKey||!currentUser){setAuthMessage('Entre na conta para zerar o resultado.',true);return;}
  const mode=(document.getElementById('accountMode')?.value||'DEMO').toUpperCase();
  if(!confirm('Zerar o resultado diário e histórico '+mode+' desta conta? O servidor só permite se não houver motor, compra ou contrato ativo.'))return;
  try{
    const r=await fetch(EXNOVA_BACKEND_URL+'/api/robot/daily-reset',{method:'POST',headers:headersServidor(),body:JSON.stringify({mode}),cache:'no-store'});
    const d=await r.json();if(!r.ok||!d.ok)throw new Error(d.error||'Não foi possível zerar.');
    statusMotorServidor=d.status||null;setAuthMessage('Resultado diário '+mode+' zerado no servidor.');await consultarStatusMotor(true);
  }catch(e){setAuthMessage(e.message,true);}
  atualizarPainelAuto();
}

// Exibe o estado do backend independentemente da autorização Deriv.
async function verificarSaudeBackend(){
  try{const r=await fetch(EXNOVA_BACKEND_URL+'/health',{cache:'no-store'});const d=await r.json();
    if(!r.ok||d.status!=='online'||d.mode!=='OAUTH-PER-USER'||d.multiUserEngines!==true)throw new Error('Backend incompatível com motores multiusuário.');
    if(!serverKey){atualizarBackendStatus('BACKEND ONLINE — MULTIUSUÁRIO DISPONÍVEL');return true;}
    return true;
  }catch(e){atualizarBackendStatus('BACKEND NÃO CONECTADO: '+e.message,true);return false;}
}
document.getElementById('accountMode')?.addEventListener('change',async()=>{
  const mode=document.getElementById('accountMode').value;
  document.getElementById('realConfirmArea').style.display=mode==='REAL'?'block':'none';
  backendValidated=false;await verificarSaudeBackend();
  if(serverKey&&currentUser)await testarBackend(true);
  atualizarPainelAuto();
});
setInterval(()=>{if(serverKey&&currentUser)consultarStatusMotor(true);},5000);
verificarSaudeBackend();
