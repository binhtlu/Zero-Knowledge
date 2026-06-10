import { useState, useEffect } from 'react';
import { P, Q, G, modPow, randomBigIntBelow } from './cryptoUtils';
import InteractiveTab from './components/InteractiveTab';
import ScenariosTab from './components/ScenariosTab';
import BenchmarkTab from './components/BenchmarkTab';
import MathTab from './components/MathTab';
import './App.css';

export default function App() {
  const [activeTab, setActiveTab] = useState('interactive'); // 'interactive' | 'scenarios' | 'benchmark' | 'math'
  
  // Shared Sandbox/Playground States
  const [aliceSecretX, setAliceSecretX] = useState(null);
  const [alicePublicY, setAlicePublicY] = useState(null);
  const [mallorySecretX, setMallorySecretX] = useState(null);
  const [malloryPublicY, setMalloryPublicY] = useState(null);

  // Initialize keys on load
  useEffect(() => {
    generateNewKeys('Alice');
    generateNewKeys('Mallory');
  }, []);

  const generateNewKeys = (type) => {
    const x = randomBigIntBelow(Q);
    const y = modPow(G, x, P);
    if (type === 'Alice') {
      setAliceSecretX(x);
      setAlicePublicY(y);
    } else {
      setMallorySecretX(x);
      setMalloryPublicY(y);
    }
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 font-sans selection:bg-purple-500/30 selection:text-purple-200">
      
      {/* Decorative background glow effects */}
      <div className="fixed -top-40 -left-40 w-96 h-96 bg-purple-500/10 rounded-full blur-[120px] pointer-events-none"></div>
      <div className="fixed top-1/2 right-0 w-[500px] h-[500px] bg-indigo-500/5 rounded-full blur-[150px] pointer-events-none"></div>
      <div className="fixed -bottom-40 left-1/3 w-96 h-96 bg-emerald-500/5 rounded-full blur-[120px] pointer-events-none"></div>

      {/* HEADER SECTION */}
      <header className="max-w-7xl mx-auto pt-12 pb-8 px-4 md:px-8 border-b border-slate-800">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-6">
          <div className="space-y-2">
            <div className="inline-flex items-center gap-2 bg-purple-500/10 border border-purple-500/30 px-3 py-1 rounded-full">
              <span className="w-2.5 h-2.5 rounded-full bg-purple-400 animate-pulse"></span>
              <span className="text-[10px] font-black uppercase tracking-widest text-purple-400">Schnorr Identification Suite</span>
            </div>
            <h1 className="text-4xl md:text-5xl font-black tracking-tight bg-clip-text text-transparent bg-gradient-to-r from-purple-400 via-indigo-200 to-sky-400">
              Zero-Knowledge Proof Lab
            </h1>
            <p className="text-slate-400 font-medium text-sm md:text-base max-w-3xl">
              Mô phỏng trực quan & kiểm tra các kịch bản bảo mật của Giao thức xác thực không tiết lộ tri thức (Schnorr ZKP) trên nhóm MODP 2048-bit tiêu chuẩn.
            </p>
          </div>
          <div className="flex-shrink-0 flex items-center gap-4 bg-slate-900/80 backdrop-blur px-5 py-4 rounded-3xl border border-slate-800">
            <div className="text-right">
              <p className="text-[10px] font-bold text-slate-500 uppercase tracking-widest">SUBGROUP MODULUS SIZE</p>
              <p className="text-base font-black text-slate-200">2048 Bits (Safe Prime)</p>
            </div>
            <div className="w-px h-8 bg-slate-800"></div>
            <div>
              <p className="text-[10px] font-bold text-slate-500 uppercase tracking-widest">SUBGROUP GENERATOR</p>
              <p className="text-base font-black text-purple-400">g = 4</p>
            </div>
          </div>
        </div>
        
        {/* Navigation Tabs */}
        <div className="flex flex-wrap gap-2 mt-8">
          <button
            onClick={() => setActiveTab('interactive')}
            className={`px-6 py-3 rounded-2xl text-xs font-black uppercase tracking-widest transition-all ${
              activeTab === 'interactive' 
                ? 'bg-purple-600 text-white shadow-lg shadow-purple-600/20' 
                : 'bg-slate-900 text-slate-400 hover:text-slate-200 border border-slate-800 hover:border-slate-700'
            }`}
          >
            🔬 Sandbox & Playgrounds
          </button>
          <button
            onClick={() => setActiveTab('scenarios')}
            className={`px-6 py-3 rounded-2xl text-xs font-black uppercase tracking-widest transition-all ${
              activeTab === 'scenarios' 
                ? 'bg-purple-600 text-white shadow-lg shadow-purple-600/20' 
                : 'bg-slate-900 text-slate-400 hover:text-slate-200 border border-slate-800 hover:border-slate-700'
            }`}
          >
            🧪 Automated Scenarios
          </button>
          <button
            onClick={() => setActiveTab('benchmark')}
            className={`px-6 py-3 rounded-2xl text-xs font-black uppercase tracking-widest transition-all ${
              activeTab === 'benchmark' 
                ? 'bg-purple-600 text-white shadow-lg shadow-purple-600/20' 
                : 'bg-slate-900 text-slate-400 hover:text-slate-200 border border-slate-800 hover:border-slate-700'
            }`}
          >
            📊 Performance Benchmarks
          </button>
          <button
            onClick={() => setActiveTab('math')}
            className={`px-6 py-3 rounded-2xl text-xs font-black uppercase tracking-widest transition-all ${
              activeTab === 'math' 
                ? 'bg-purple-600 text-white shadow-lg shadow-purple-600/20' 
                : 'bg-slate-900 text-slate-400 hover:text-slate-200 border border-slate-800 hover:border-slate-700'
            }`}
          >
            📚 Cryptographic Math
          </button>
        </div>
      </header>

      <main className="max-w-7xl mx-auto px-4 md:px-8 py-8">
        
        {/* TAB 1: SANDBOX & PLAYGROUNDS */}
        {activeTab === 'interactive' && (
          <InteractiveTab
            aliceSecretX={aliceSecretX}
            alicePublicY={alicePublicY}
            mallorySecretX={mallorySecretX}
            malloryPublicY={malloryPublicY}
            generateNewKeys={generateNewKeys}
          />
        )}

        {/* TAB 2: AUTOMATED SECURITY SCENARIOS */}
        {activeTab === 'scenarios' && (
          <ScenariosTab
            aliceSecretX={aliceSecretX}
            alicePublicY={alicePublicY}
            mallorySecretX={mallorySecretX}
            malloryPublicY={malloryPublicY}
          />
        )}

        {/* TAB 3: PERFORMANCE BENCHMARK */}
        {activeTab === 'benchmark' && (
          <BenchmarkTab
            aliceSecretX={aliceSecretX}
            alicePublicY={alicePublicY}
          />
        )}

        {/* TAB 4: MATHEMATICAL/ALGORITHMIC TUTORIAL */}
        {activeTab === 'math' && <MathTab />}

      </main>

      {/* FOOTER */}
      <footer className="max-w-7xl mx-auto py-12 px-4 md:px-8 border-t border-slate-900 text-center text-xs text-slate-500">
        <p>© 2026 Interactive Cryptography Lab. All rights reserved.</p>
        <p className="mt-1">Môi trường thực hành Schnorr ZKP an toàn tối ưu.</p>
      </footer>

    </div>
  );
}
