import { useState } from 'react';
import { P, Q, G } from '../cryptoUtils';
import BenchmarkWorker from './benchmark.worker?worker';

export default function BenchmarkTab({
  aliceSecretX,
  alicePublicY
}) {
  const [benchmarkTrials, setBenchmarkTrials] = useState(200); // Default to a robust 50 trials
  const [benchmarkRunning, setBenchmarkRunning] = useState(false);
  const [benchmarkData, setBenchmarkData] = useState(null);
  
  // Progress indicators
  const [progressPercent, setProgressPercent] = useState(0);
  const [progressPhase, setProgressPhase] = useState('');

  // Helper to map duration in ms to a position on a segmented scale:
  // 0% - 25%: < 100 ms (Gần như tức thời)
  // 25% - 50%: 100 - 1000 ms (Có độ trễ chấp nhận được)
  // 50% - 75%: 1s - 10s (Bắt đầu thấy chậm)
  // 75% - 100%: > 10s (Dễ bỏ cuộc)
  const getScalePosition = (ms) => {
    if (ms < 100) {
      return (ms / 100) * 25;
    } else if (ms < 1000) {
      return 25 + ((ms - 100) / 900) * 25;
    } else if (ms < 10000) {
      return 50 + ((ms - 1000) / 9000) * 25;
    } else {
      return 75 + Math.min(25, ((ms - 10000) / 20000) * 25);
    }
  };

  const runBenchmarks = () => {
    if (!aliceSecretX || !alicePublicY) {
      alert("Vui lòng khởi tạo khóa trên tab Sandbox trước!");
      return;
    }

    setBenchmarkRunning(true);
    setBenchmarkData(null);
    setProgressPercent(0);
    setProgressPhase('Đang khởi tạo Web Worker...');

    try {
      const worker = new BenchmarkWorker();

      worker.postMessage({
        trials: Math.max(1, parseInt(benchmarkTrials) || 10),
        aliceSecretX_str: aliceSecretX.toString(),
        alicePublicY_str: alicePublicY.toString(),
        P_str: P.toString(),
        Q_str: Q.toString(),
        G_str: G.toString()
      });

      worker.onmessage = (e) => {
        const { type, percent, phase, data, message } = e.data;
        if (type === 'progress') {
          setProgressPercent(percent);
          setProgressPhase(phase);
        } else if (type === 'result') {
          setBenchmarkData(data);
          setBenchmarkRunning(false);
          worker.terminate();
        } else if (type === 'error') {
          alert("Benchmark error: " + message);
          setBenchmarkRunning(false);
          worker.terminate();
        }
      };

      worker.onerror = (err) => {
        console.error(err);
        alert("Worker error: " + err.message);
        setBenchmarkRunning(false);
        worker.terminate();
      };
    } catch (err) {
      console.error(err);
      alert("Không thể khởi tạo Web Worker: " + err.message);
      setBenchmarkRunning(false);
    }
  };

  return (
    <div className="space-y-8 animate-in fade-in slide-in-from-bottom-4 duration-300">
      <div className="bg-slate-900/50 backdrop-blur-md p-6 md:p-8 rounded-[2rem] border border-slate-800 shadow-xl">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-6 mb-8 pb-6 border-b border-slate-800">
          <div>
            <h3 className="text-lg font-black text-slate-200 uppercase tracking-tight">📊 Hiệu năng & Quy mô Bằng chứng (Benchmark Suite)</h3>
            <p className="text-xs text-slate-500">Đo lường thời gian thực hiện trung bình của các giai đoạn mật mã tính bằng mili-giây (ms).</p>
          </div>
          <div className="flex items-center gap-4">
            <div className="flex items-center gap-2">
              <label className="text-[10px] font-bold text-slate-500 uppercase tracking-wider">Số lần chạy (Trials)</label>
              <input
                type="number"
                value={benchmarkTrials}
                onChange={(e) => setBenchmarkTrials(Math.max(1, Math.min(200, parseInt(e.target.value) || 1)))}
                className="w-20 bg-slate-950 border border-slate-800 rounded-lg px-2 py-1 text-xs text-center font-bold text-purple-400 outline-none"
              />
            </div>
            <button
              onClick={runBenchmarks}
              disabled={benchmarkRunning}
              className="px-6 py-2.5 bg-purple-600 hover:bg-purple-700 disabled:opacity-50 text-white rounded-xl text-xs font-black uppercase tracking-wider transition-all shadow-md active:scale-95"
            >
              {benchmarkRunning ? "Đang xử lý..." : "Chạy Benchmark"}
            </button>
          </div>
        </div>

        {benchmarkRunning && (
          <div className="py-12 flex flex-col items-center justify-center space-y-6 max-w-md mx-auto">
            <svg className="animate-spin h-10 w-10 text-purple-500" viewBox="0 0 24 24">
              <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" fill="none"></circle>
              <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
            </svg>
            <div className="w-full space-y-2 text-center">
              <p className="text-xs font-black uppercase tracking-widest text-slate-300">{progressPhase}</p>
              <div className="w-full h-2 bg-slate-950 rounded-full overflow-hidden border border-slate-800">
                <div className="h-full bg-gradient-to-r from-purple-500 to-indigo-500 transition-all duration-150" style={{ width: `${progressPercent}%` }}></div>
              </div>
              <p className="text-[10px] text-slate-500 font-bold uppercase tracking-widest">{progressPercent}% Hoàn tất</p>
            </div>
          </div>
        )}

        {!benchmarkRunning && !benchmarkData && (
          <div className="py-20 text-center text-slate-500">
            <span className="text-5xl block mb-4">⚡</span>
            <p className="text-sm font-black uppercase tracking-widest">Đang chờ khởi chạy benchmark</p>
          </div>
        )}

        {benchmarkData && (
          <div className="space-y-8 animate-in zoom-in-95 duration-300">
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-8">
              {/* Timing metrics */}
              <div className="space-y-6">
                <h4 className="text-sm font-black text-slate-300 uppercase tracking-wider">Thời gian thực thi trung bình ({benchmarkData.trials} vòng chạy)</h4>
                
                <div className="space-y-4">
                  {/* Metric 1 */}
                  <div>
                    <div className="flex justify-between text-xs font-bold text-slate-400 mb-1">
                      <span>Khởi tạo khóa (Key Generation)</span>
                      <span className="text-purple-400">{benchmarkData.keygenTime.toFixed(3)} ms</span>
                    </div>
                    <div className="w-full h-2 bg-slate-950 rounded-full overflow-hidden">
                      <div className="h-full bg-purple-500 rounded-full" style={{ width: `${Math.min(benchmarkData.keygenTime * 5, 100)}%` }}></div>
                    </div>
                  </div>

                  {/* Metric 2 */}
                  <div>
                    <div className="flex justify-between text-xs font-bold text-slate-400 mb-1">
                      <span>Tạo bằng chứng Fiat-Shamir (Proof Generation)</span>
                      <span className="text-indigo-400">{benchmarkData.proveTime.toFixed(3)} ms</span>
                    </div>
                    <div className="w-full h-2 bg-slate-950 rounded-full overflow-hidden">
                      <div className="h-full bg-indigo-500 rounded-full" style={{ width: `${Math.min(benchmarkData.proveTime * 5, 100)}%` }}></div>
                    </div>
                  </div>

                  {/* Metric 3 */}
                  <div>
                    <div className="flex justify-between text-xs font-bold text-slate-400 mb-1">
                      <span>Xác minh bằng chứng FS (Proof Verification)</span>
                      <span className="text-sky-400">{benchmarkData.verifyTime.toFixed(3)} ms</span>
                    </div>
                    <div className="w-full h-2 bg-slate-950 rounded-full overflow-hidden">
                      <div className="h-full bg-sky-500 rounded-full" style={{ width: `${Math.min(benchmarkData.verifyTime * 5, 100)}%` }}></div>
                    </div>
                  </div>

                  {/* Metric 4 */}
                  <div>
                    <div className="flex justify-between text-xs font-bold text-slate-400 mb-1">
                      <span>Phiên tương tác 3 bước (Full Interactive Session)</span>
                      <span className="text-emerald-400">{benchmarkData.sessionTime.toFixed(3)} ms</span>
                    </div>
                    <div className="w-full h-2 bg-slate-950 rounded-full overflow-hidden">
                      <div className="h-full bg-emerald-500 rounded-full" style={{ width: `${Math.min(benchmarkData.sessionTime * 5, 100)}%` }}></div>
                    </div>
                  </div>
                </div>
              </div>

              {/* Size metrics */}
              <div className="bg-slate-950/80 p-6 rounded-3xl border border-slate-800 space-y-6">
                <h4 className="text-sm font-black text-slate-300 uppercase tracking-wider">Thông số kỹ thuật của bằng chứng (NI Proof Size)</h4>
                
                <div className="grid grid-cols-2 gap-4 font-mono text-xs">
                  <div className="bg-slate-900 p-4 rounded-xl border border-slate-800">
                    <span className="text-[10px] text-slate-500 font-bold block mb-1">P MODULUS BIT SIZE</span>
                    <span className="text-base font-black text-slate-300">{benchmarkData.modulusBits} bits</span>
                  </div>
                  <div className="bg-slate-900 p-4 rounded-xl border border-slate-800">
                    <span className="text-[10px] text-slate-500 font-bold block mb-1">TOTAL PROOF SIZE</span>
                    <span className="text-base font-black text-purple-400">{benchmarkData.totalBytes} bytes</span>
                  </div>
                </div>

                <div className="space-y-3 font-mono text-[11px] text-slate-400 border-t border-slate-800 pt-4">
                  <div className="flex justify-between">
                    <span>Commitment t size:</span>
                    <span className="text-slate-300">{benchmarkData.commitmentBytes} bytes</span>
                  </div>
                  <div className="flex justify-between">
                    <span>Challenge c size:</span>
                    <span className="text-slate-300">{benchmarkData.challengeBytes} bytes</span>
                  </div>
                  <div className="flex justify-between">
                    <span>Response s size:</span>
                    <span className="text-slate-300">{benchmarkData.responseBytes} bytes</span>
                  </div>
                </div>
              </div>
            </div>

            {/* UX Response Time Perception Chart */}
            <div className="bg-slate-950/80 p-6 md:p-8 rounded-3xl border border-slate-800 space-y-6">
              <div>
                <h4 className="text-sm font-black text-slate-300 uppercase tracking-wider">⏱️ Bản Đồ Cảm Nhận Thời Gian Phản Hồi (UX Time Perception)</h4>
                <p className="text-xs text-slate-500 mt-1">So sánh hiệu năng thực tế với các mốc thời gian nhận thức chuẩn của người dùng (từ xanh lá đến đỏ đậm).</p>
              </div>

              {/* Threshold Legend */}
              <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 bg-slate-900/40 p-4 rounded-2xl border border-slate-800/50 text-xs">
                <div className="flex items-center gap-2">
                  <span className="w-3 h-3 rounded-full bg-emerald-500 shadow-[0_0_8px_rgba(16,185,129,0.5)]"></span>
                  <div>
                    <p className="font-black text-slate-300">&lt; 100 ms</p>
                    <p className="text-[10px] text-emerald-400 font-bold">⚡ Gần như tức thời</p>
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <span className="w-3 h-3 rounded-full bg-amber-500 shadow-[0_0_8px_rgba(245,158,11,0.5)]"></span>
                  <div>
                    <p className="font-black text-slate-300">100 - 1000 ms</p>
                    <p className="text-[10px] text-amber-400 font-bold">⚠️ Trễ nhẹ (Chấp nhận)</p>
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <span className="w-3 h-3 rounded-full bg-orange-500 shadow-[0_0_8px_rgba(249,115,22,0.5)]"></span>
                  <div>
                    <p className="font-black text-slate-300">&gt; 1 giây</p>
                    <p className="text-[10px] text-orange-400 font-bold">🐢 Bắt đầu thấy chậm</p>
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <span className="w-3 h-3 rounded-full bg-rose-600 shadow-[0_0_8px_rgba(225,29,72,0.5)]"></span>
                  <div>
                    <p className="font-black text-slate-300">&gt; 10 giây</p>
                    <p className="text-[10px] text-rose-400 font-bold">🚨 Dễ bỏ cuộc</p>
                  </div>
                </div>
              </div>

              {/* Logarithmic / Segmented Comparison Bars */}
              <div className="space-y-6 pt-2">
                {[
                  { name: "Khởi tạo khóa (Key Generation) - 1 lượt", val: benchmarkData.keygenTime },
                  { name: "Tạo bằng chứng (Proof Generation) - 1 lượt", val: benchmarkData.proveTime },
                  { name: "Xác minh bằng chứng (Verification) - 1 lượt", val: benchmarkData.verifyTime },
                  { name: "Phiên tương tác 3 bước (Session) - 1 lượt", val: benchmarkData.sessionTime },
                  { name: `Tổng toàn bộ Suite (${benchmarkData.trials} vòng chạy liên tục)`, val: (benchmarkData.keygenTime + benchmarkData.proveTime + benchmarkData.verifyTime + benchmarkData.sessionTime) * benchmarkData.trials, isTotal: true }
                ].map((item, idx) => {
                  const pos = getScalePosition(item.val);
                  
                  let uxLabel = "";
                  let badgeClass = "";
                  if (item.val < 100) {
                    uxLabel = "Tức thời";
                    badgeClass = "text-emerald-400 bg-emerald-500/10 border-emerald-500/20";
                  } else if (item.val <= 1000) {
                    uxLabel = "Chấp nhận được";
                    badgeClass = "text-amber-400 bg-amber-500/10 border-amber-500/20";
                  } else if (item.val <= 10000) {
                    uxLabel = "Cảm thấy chậm";
                    badgeClass = "text-orange-400 bg-orange-500/10 border-orange-500/20";
                  } else {
                    uxLabel = "Dễ bỏ cuộc";
                    badgeClass = "text-rose-400 bg-rose-500/10 border-rose-500/20";
                  }

                  const formattedVal = item.val >= 1000
                    ? `${(item.val / 1000).toFixed(3)} s`
                    : `${item.val.toFixed(3)} ms`;

                  return (
                    <div key={idx} className="space-y-2">
                      <div className="flex justify-between items-center text-xs">
                        <span className={`font-bold ${item.isTotal ? 'text-purple-300 font-extrabold' : 'text-slate-400'}`}>
                          {item.name}
                        </span>
                        <div className="flex items-center gap-2">
                          <span className="font-mono text-slate-300 font-bold">{formattedVal}</span>
                          {!item.isTotal && (
                            <span className={`text-[9px] font-black uppercase px-2 py-0.5 rounded border ${badgeClass}`}>
                              {uxLabel}
                            </span>
                          )}
                        </div>
                      </div>
                      
                      {!item.isTotal && (
                        <div className="relative w-full h-3 bg-slate-900 rounded-full border border-slate-800 overflow-visible">
                          {/* Gradient spectrum background */}
                          <div className="absolute inset-0 rounded-full bg-gradient-to-r from-emerald-500 via-amber-400 via-orange-500 to-rose-600 opacity-80 h-full"></div>
                          
                          {/* Section dividers */}
                          <div className="absolute left-[25%] top-0 bottom-0 w-[1px] bg-slate-950/40"></div>
                          <div className="absolute left-[50%] top-0 bottom-0 w-[1px] bg-slate-950/40"></div>
                          <div className="absolute left-[75%] top-0 bottom-0 w-[1px] bg-slate-950/40"></div>
                          
                          {/* Hoverable indicator pin */}
                          <div 
                            className="absolute top-1/2 -translate-y-1/2 w-4 h-4 rounded-full bg-white border-2 border-slate-950 shadow-xl flex items-center justify-center -ml-2 transition-all duration-500 hover:scale-125 cursor-help"
                            style={{ left: `${pos}%` }}
                            title={`${item.name}: ${item.val.toFixed(3)} ms`}
                          >
                            <div className="w-1.5 h-1.5 rounded-full bg-slate-900"></div>
                          </div>
                        </div>
                      )}
                    </div>
                  );
                })}

                {/* X-Axis scale markings */}
                <div className="relative w-full text-[9px] font-mono font-bold text-slate-500 h-4 mt-1">
                  <span className="absolute left-0">0 ms</span>
                  <span className="absolute left-[25%] -translate-x-1/2">100 ms</span>
                  <span className="absolute left-[50%] -translate-x-1/2">1 s</span>
                  <span className="absolute left-[75%] -translate-x-1/2">10 s</span>
                  <span className="absolute right-0">30 s+</span>
                </div>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
