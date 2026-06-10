# Phân tích & Giải thích Mã nguồn `App.jsx` (Schnorr Zero-Knowledge Proof Lab)

Tệp tin `src/App.jsx` là thành phần chính điều khiển toàn bộ ứng dụng **Zero-Knowledge Proof Lab** (Phòng thí nghiệm bằng chứng không tiết lộ tri thức). Ứng dụng này mô phỏng, trực quan hóa và kiểm tra hiệu năng cũng như độ an toàn của **Giao thức nhận dạng Schnorr (Schnorr Identification Protocol)** sử dụng nhóm nhân MODP 2048-bit tiêu chuẩn.

Dưới đây là phần giải thích chi tiết cấu trúc, thuật toán và các tính năng có trong mã nguồn.

---

## 1. Tham số Nhóm Công khai (Public Group Parameters)

Ở đầu tệp tin (Dòng 5 - 23), mã nguồn định nghĩa các tham số nhóm mật mã chuẩn dựa trên **RFC 3526 2048-bit MODP Safe Prime Group**:

- `P_HEX`: Chuỗi Hex biểu diễn số nguyên tố an toàn $P$ (Safe Prime) dài 2048 bit.
- `P`: Số nguyên tố $P$ được chuyển sang kiểu dữ liệu `BigInt` của JavaScript để xử lý số lớn không bị mất độ chính xác.
- `Q`: Bậc của nhóm con (subgroup order), được tính bằng công thức: $Q = \frac{P - 1}{2}$. Vì $P$ là số nguyên tố an toàn, nên $Q$ cũng là một số nguyên tố lớn.
- `G = 4n`: Phần tử sinh (generator) của nhóm con bậc $Q$. Việc chọn $G = 4$ ($2^2$) đảm bảo $G$ là một thặng dư bậc hai (quadratic residue - QR) modulo $P$, sinh ra một nhóm con có bậc nguyên tố $Q$, giúp tăng cường độ an toàn bảo mật trước các cuộc tấn công nhóm con nhỏ (small subgroup attacks).

---

## 2. Các Hàm Tiện ích Mật mã (Cryptographic Utility Functions)

Mã nguồn chứa các hàm toán học hỗ trợ thực hiện các phép tính số học mô-đun lớn trên dữ liệu kiểu `BigInt` (Dòng 25 - 95):

### `modPow(base, exponent, modulus)`

- **Chức năng:** Tính toán lũy thừa chia lấy dư: $base^{exponent} \pmod{modulus}$.
- **Thuật toán:** Sử dụng phương pháp **Lũy thừa nhị phân (Binary Exponentiation / Square-and-Multiply)** chạy trong độ phức tạp thời gian $O(\log(exponent))$, ngăn chặn lỗi tràn bộ nhớ hoặc treo trình duyệt khi làm việc với số mũ khổng lồ.

### `randomBigIntBelow(max)`

- **Chức năng:** Tạo ra một số nguyên ngẫu nhiên bảo mật mật mã học `BigInt` trong khoảng $[1, max - 1]$.
- **Thuật toán:** Sử dụng `window.crypto.getRandomValues()` để sinh mảng byte ngẫu nhiên an toàn, sau đó dùng kỹ thuật **Rejection Sampling (Lấy mẫu loại bỏ)**: Nếu giá trị ngẫu nhiên lớn hơn hoặc bằng `max`, hệ thống sẽ hủy và thử lại cho đến khi nhận được giá trị nhỏ hơn `max`.

### `hashChallenge(g, y, t, contextStr)`

- **Chức năng:** Tạo thách thức mật mã học (cryptographic challenge) phi tương tác cho biến đổi Fiat-Shamir.
- **Thuật toán:**
  1.  Chuyển các số `g`, khóa công khai `y`, cam kết `t` sang dạng byte Hex.
  2.  Chuyển chuỗi ngữ cảnh ký tự `contextStr` sang dạng byte Hex.
  3.  Nối các trường lại với nhau bằng dấu gạch đứng `|` (mã hex là `7c`).
  4.  Băm toàn bộ chuỗi bằng thuật toán **SHA-256** thông qua thư viện `crypto-js`.
  5.  Chuyển kết quả băm thành `BigInt` và thực hiện chia dư cho $Q$ để đảm bảo thách thức $c \in [0, Q-1]$.

### `formatBigInt(num, length)`

- **Chức năng:** Định dạng hiển thị các số nguyên `BigInt` khổng lồ dưới dạng rút gọn để tối ưu hóa không gian hiển thị trên giao diện (ví dụ: `0xABCD...1234`).

---

## 3. Quản lý Trạng thái React (State Management)

Hợp phần `App` (Dòng 97 - 817) định nghĩa các trạng thái (`useState`) để điều hành ứng dụng:

| Tên State                             | Kiểu dữ liệu | Vai trò                                                                            |
| :------------------------------------ | :----------- | :--------------------------------------------------------------------------------- |
| `activeTab`                           | String       | Quản lý tab đang hiển thị (`interactive`, `scenarios`, `benchmark`, `math`).       |
| `aliceSecretX`, `alicePublicY`        | BigInt       | Cặp khóa riêng tư/công khai của Alice (Người chứng minh trung thực).               |
| `mallorySecretX`, `malloryPublicY`    | BigInt       | Cặp khóa của Mallory (Kẻ tấn công / Người chứng minh mạo danh).                    |
| `interactiveStep`                     | Number       | Bước hiện tại của chế độ tương tác (0 đến 3).                                      |
| `sessionNonceR`, `sessionCommitmentT` | String       | Cặp số ngẫu nhiên bí mật $r$ và cam kết công khai $t = g^r \pmod P$ của phiên.     |
| `sessionChallengeC`                   | String       | Thách thức ngẫu nhiên $c$ do Verifier gửi trong phiên tương tác.                   |
| `sessionResponseS`                    | String       | Phản hồi $s = r + c \cdot x \pmod Q$ do Prover gửi lại.                            |
| `interactiveResult`                   | Object       | Lưu kết quả xác thực (`success`) kèm danh sách nhật ký (`logs`).                   |
| `selectedProver`                      | String       | Người đóng vai Prover trong Sandbox (`Alice`, `Mallory`, hoặc `Forger` - Đoán mò). |
| `niContext`                           | String       | Chuỗi ngữ cảnh (Context string) cho chế độ phi tương tác Fiat-Shamir.              |
| `niProof`                             | Object       | Gói bằng chứng phi tương tác gồm $\{t, c, s\}$.                                    |
| `terminalLogs`                        | Array        | Nhật ký hiển thị trên màn hình giả lập Terminal của Tab Scenarios.                 |
| `benchmarkData`                       | Object       | Lưu trữ dữ liệu đo đạc hiệu năng (thời gian chạy, kích thước byte).                |

---

## 4. Các Tiến trình trong Giao thức Schnorr (Protocol Workflows)

### A. Chế độ Tương tác (3-Move Sigma Protocol)

Mô phỏng quy trình xác thực qua 3 bước bắt tay giữa Người chứng minh (Prover) và Người xác minh (Verifier):

```mermaid
sequenceDiagram
    autonumber
    actor Prover as Prover (Alice/Mallory)
    actor Verifier as Verifier (Server)

    Note over Prover: Bước 1: Cam kết (Commitment)
    rect rgba(147, 51, 234, 0.1)
        Prover->>Prover: Chọn r ngẫu nhiên < Q<br/>Tính t = g^r mod P
        Prover->>Verifier: Gửi cam kết t
    end

    Note over Verifier: Bước 2: Thách thức (Challenge)
    rect rgba(99, 102, 241, 0.1)
        Verifier->>Verifier: Chọn c ngẫu nhiên < Q
        Verifier->>Prover: Gửi thách thức c
    end

    Note over Prover: Bước 3: Phản hồi & Xác minh
    rect rgba(16, 185, 129, 0.1)
        Prover->>Prover: Tính phản hồi s = (r + c * x) mod Q
        Prover->>Verifier: Gửi phản hồi s
        Verifier->>Verifier: Kiểm tra xem g^s ≡ t * y^c mod P?
    end
```

Các hàm tương ứng trong mã nguồn:

- `runInteractiveCommitment()`: Tạo nonce $r$ và tính $t = g^r \pmod P$. Gửi $t$.
- `runInteractiveChallenge()`: Sinh ngẫu nhiên thách thức $c$ từ phía Verifier.
- `runInteractiveVerify()`: Tính phản hồi $s = r + c \cdot x \pmod Q$ (hoặc chọn ngẫu nhiên $s$ nếu là kẻ giả mạo đoán mò). Verifier kiểm tra phương trình:
  $$g^s \equiv t \cdot y^c \pmod P$$
  Nếu khớp thì chấp nhận xác thực, ngược lại từ chối.

### B. Biến đổi Phi tương tác (Non-Interactive Fiat-Shamir Transform)

Thay thế vai trò gửi thách thức của Verifier bằng một hàm băm một chiều. Điều này cho phép Prover tự tạo ra bằng chứng mà không cần giao tiếp trực tuyến với Verifier trước đó:

- **Hàm tạo bằng chứng (`runNiProve`)**:
  1. Sinh số ngẫu nhiên bí mật $r$.
  2. Tính cam kết $t = g^r \pmod P$.
  3. Tính thách thức $c = \text{hashChallenge}(g, y, t, \text{context}) \pmod Q$.
  4. Tính phản hồi $s = (r + c \cdot x) \pmod Q$.
  5. Đóng gói bằng chứng dạng $\{t, c, s\}$.
- **Hàm kiểm tra bằng chứng (`runNiVerify`)**:
  1. Nhận vào $\{t, c, s\}$ và khóa công khai $y$.
  2. Tính lại thách thức kỳ vọng: $c' = \text{hashChallenge}(g, y, t, \text{context}) \pmod Q$.
  3. Kiểm tra xem $c'$ có khớp với $c$ nhận được hay không.
  4. Kiểm tra đẳng thức toán học: $g^s \equiv t \cdot y^c \pmod P$.
  5. Nếu cả hai điều kiện trên đều thỏa mãn, bằng chứng được chấp nhận.

---

## 5. Kịch bản Kiểm thử Bảo mật Tự động (Automated Security Scenarios)

Mã nguồn tích hợp một trình mô phỏng các bài kiểm tra bảo mật (Dòng 325 - 559) tương tự như tệp tin kịch bản `experiments.py`:

1.  **Scenario 1: Correctness (Tính đúng đắn)**
    - _Mục đích:_ Xác nhận rằng người dùng trung thực có khóa bí mật đúng sẽ luôn luôn được hệ thống chấp nhận trong cả chế độ tương tác và phi tương tác.
2.  **Scenario 2: Soundness / Impersonation (Tính vững chắc / Chống mạo danh)**
    - _Mục đích:_ Chứng minh Mallory không thể đăng nhập giả danh Alice. Mallory sử dụng khóa bí mật sai ($x_{Mallory}$ thay vì $x_{Alice}$) hoặc đoán mò phản hồi $s$ ngẫu nhiên thì đều bị Verifier phát hiện và từ chối.
3.  **Scenario 3: Replay Resistance (Chống tấn công phát lại)**
    - _Mục đích:_ Đảm bảo bằng chứng xác thực tạo ra cho phiên đăng nhập A (`session-AAA`) không thể bị kẻ xấu đánh cắp và dùng lại để đăng nhập vào phiên B (`session-BBB`). Sự ràng buộc của tham số `context` vào hàm băm thách thức $c$ giúp ngăn chặn hoàn toàn lỗ hổng này.
4.  **Scenario 4: Tamper Resistance (Tính chống giả mạo)**
    - _Mục đích:_ Đảm bảo tính toàn vẹn dữ liệu. Bất kỳ thay đổi nhỏ nào (cộng thêm 1) lên $t$, $c$, hoặc $s$ trong gói bằng chứng phi tương tác đều dẫn đến việc xác minh thất bại.
5.  **Scenario 5: Zero-Knowledge (Tính không tiết lộ tri thức - Bộ mô phỏng)**
    - _Mục đích:_ Chứng minh cuộc đối thoại xác thực không rò rỉ bất kỳ thông tin nào về khóa bí mật $x$.
    - _Cách thức:_ Chạy một **Bộ mô phỏng (Simulator)** không biết khóa bí mật $x$. Bộ mô phỏng chọn ngẫu nhiên thách thức $c_{sim}$ và phản hồi $s_{sim}$ trước, sau đó tính ngược lại cam kết tương thích $t_{sim} = g^{s_{sim}} \cdot y^{-c_{sim}} \pmod P$. Toàn bộ $100/100$ bằng chứng mô phỏng này đều vượt qua khâu kiểm tra toán học của Verifier. Điều này chứng minh rằng dữ liệu giao dịch thực tế không chứa thông tin đặc biệt nào về $x$ (vì dữ liệu có phân phối xác suất hoàn toàn giống có thể được tạo ra mà không cần $x$).

---

## 6. Đo hiệu năng & Kích thước Bằng chứng (Performance Benchmarks)

Tab Benchmark (Dòng 561 - 653) cung cấp bài test đo đạc tốc độ xử lý của trình duyệt thông qua hàm `runBenchmarks()` chạy lặp lại $N$ lần:

- **Thời gian sinh khóa (KeyGen Time):** Tính toán thời gian sinh $x$ ngẫu nhiên và tính $y = g^x \pmod P$.
- **Thời gian tạo bằng chứng (Prove Time):** Thời gian thực hiện các phép tính số học mô-đun để tạo ra gói bằng chứng phi tương tác offline.
- **Thời gian xác minh bằng chứng (Verify Time):** Tốc độ kiểm tra bằng chứng của máy chủ (Verifier).
- **Kích thước bằng chứng (Proof Size):** Tính toán dung lượng lưu trữ của gói bằng chứng dựa trên kích cỡ bit thực tế của các giá trị $\{t, c, s\}$ (mỗi thành phần chiếm xấp xỉ 256 byte, tổng gói bằng chứng khoảng 768 byte trên nhóm 2048-bit).

---

## 7. Cấu trúc Giao diện Người dùng (User Interface)

Giao diện (Dòng 655 - 1481) được xây dựng theo phong cách hiện đại, tối giản và khoa học:

- **Header:** Hiển thị tiêu đề ứng dụng, thông tin tham số nhóm mật mã ($2048$ bit, $g = 4$) và hệ thống tab điều hướng.
- **Tab 1 (Sandbox & Playgrounds):**
  - Bảng hiển thị cặp khóa động của Alice và Mallory (cho phép sinh lại khóa ngẫu nhiên).
  - Khu vực tương tác 3 bước (Interactive) trực quan hóa trạng thái hoàn thành của từng bước.
  - Khu vực phi tương tác Fiat-Shamir (Non-interactive) cho phép nhập chuỗi ngữ cảnh tùy ý và thực hiện gửi bằng chứng.
- **Tab 2 (Automated Scenarios):**
  - Một hệ thống mô phỏng dòng lệnh (Terminal Output) nền tối. Khi người dùng chạy các kịch bản thử nghiệm, kết quả chi tiết từng bước sẽ được in ra theo thời gian thực tại đây.
- **Tab 3 (Performance Benchmarks):**
  - Giao diện thiết lập số lượng vòng lặp (trials) và hiển thị thanh tiến trình trực quan hóa hiệu năng tính toán bằng phần trăm.
- **Tab 4 (Cryptographic Math):**
  - Cung cấp lý thuyết toán học nền tảng đằng sau giao thức Schnorr bao gồm các công thức toán học và định nghĩa cụ thể về _Completeness_, _Soundness_ và _Zero-Knowledge_.
