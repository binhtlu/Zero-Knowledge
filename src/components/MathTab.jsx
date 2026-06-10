export default function MathTab() {
  return (
    <div className="space-y-8 animate-in fade-in slide-in-from-bottom-4 duration-300">
      <div className="bg-slate-900/50 backdrop-blur-md p-6 md:p-8 rounded-[2rem] border border-slate-800 shadow-xl space-y-6">
        <h3 className="text-xl font-black text-slate-200 uppercase tracking-tight border-b border-slate-800 pb-4">
          Lý thuyết & Thuật toán xác thực Schnorr ZKP
        </h3>
        
        <div className="text-slate-400 text-sm leading-relaxed space-y-4">
          <p>
            Giao thức nhận dạng <strong>Schnorr (Schnorr, 1991)</strong> là một trong những giao thức không tiết lộ tri thức (Zero-Knowledge Proof) cơ bản và hiệu quả nhất dựa trên bài toán Lôgarit rời rạc.
          </p>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-8 my-6">
            <div className="bg-slate-950 p-6 rounded-2xl border border-slate-800">
              <h4 className="font-bold text-slate-200 mb-3 text-xs uppercase tracking-wider text-purple-400">1. Chế độ tương tác (Interactive 3-Move Sigma)</h4>
              <ul className="space-y-2 list-disc pl-4 text-xs">
                <li><strong>Thiết lập:</strong> Verifier biết khóa công khai <code className="text-slate-300">y = g^x mod p</code>. Prover biết khóa bí mật <code className="text-slate-300">x</code>.</li>
                <li><strong>Cam kết (Commitment):</strong> Prover sinh số ngẫu nhiên <code className="text-slate-300">r</code> và gửi <code className="text-slate-300">t = g^r mod p</code>.</li>
                <li><strong>Thách thức (Challenge):</strong> Verifier gửi một số ngẫu nhiên <code className="text-slate-300">c</code>.</li>
                <li><strong>Phản hồi (Response):</strong> Prover tính <code className="text-slate-300">s = (r + c * x) mod q</code> và gửi cho Verifier.</li>
                <li><strong>Xác minh (Verification):</strong> Verifier kiểm tra xem <code className="text-slate-300">g^s ≡ t * y^c mod p</code>.</li>
              </ul>
            </div>

            <div className="bg-slate-950 p-6 rounded-2xl border border-slate-800">
              <h4 className="font-bold text-slate-200 mb-3 text-xs uppercase tracking-wider text-purple-400">2. Biến đổi Fiat-Shamir (Non-Interactive)</h4>
              <p className="text-xs mb-3">
                Để loại bỏ 3 bước tương tác, chúng ta sử dụng biến đổi Fiat-Shamir bằng cách thay thế thách thức ngẫu nhiên của Verifier bằng giá trị băm mật mã:
              </p>
              <div className="bg-slate-900 p-3 rounded-lg border border-slate-800 text-[11px] font-mono text-purple-300">
                c = SHA256(g || y || t || context) mod q
              </div>
              <p className="text-xs mt-3">
                Bằng cách này, Prover có thể tự tạo ra toàn bộ gói bằng chứng <code className="text-slate-300">{`{t, c, s}`}</code> ngoại tuyến và gửi đến Verifier để xác minh trong duy nhất 1 thông điệp.
              </p>
            </div>
          </div>

          <h4 className="font-black text-slate-200 text-sm uppercase tracking-wider border-t border-slate-800 pt-4 mt-6">Các đặc tính an toàn mật mã học</h4>
          <ul className="list-disc pl-5 space-y-2 text-xs">
            <li>
              <strong>Tính đúng đắn (Completeness):</strong> Nếu Prover thực sự biết khóa bí mật <code className="text-slate-300">x</code>, phương trình xác minh sẽ luôn đúng vì:
              <br />
              <code className="block bg-slate-950 p-3 rounded-lg border border-slate-800 my-2 font-mono text-purple-300 text-center">
                g^s = g^(r + cx) = g^r * (g^x)^c = t * y^c (mod p)
              </code>
            </li>
            <li>
              <strong>Tính vững chắc (Soundness):</strong> Một kẻ mạo danh không biết <code className="text-slate-300">x</code> chỉ có cơ hội đoán đúng thách thức <code className="text-slate-300">c</code> rất nhỏ (1/q, trong đó q là số nguyên tố 2047-bit). Nếu đoán sai, kẻ mạo danh không thể tính được phản hồi <code className="text-slate-300">s</code> hợp lệ.
            </li>
            <li>
              <strong>Không tiết lộ tri thức (Zero-Knowledge):</strong> Cuộc đối thoại thực tế không làm rò rỉ bất kỳ thông tin nào về <code className="text-slate-300">x</code>. Điều này được chứng minh bằng việc một Bộ mô phỏng (Simulator) có thể dễ dàng tạo ra một cuộc đối thoại hợp lệ có cùng phân phối xác suất mà không cần biết <code className="text-slate-300">x</code> bằng cách chọn ngẫu nhiên <code className="text-slate-300">c, s</code> trước rồi tính <code className="text-slate-300">t = g^s * y^(-c) mod p</code>.
            </li>
          </ul>
        </div>
      </div>
    </div>
  );
}
