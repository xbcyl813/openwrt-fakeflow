FakeFlow（OpenWrt TC eBPF TCP/UDP 载荷注入）

FakeFlow 是一个面向 OpenWrt 的 TCP / UDP 载荷注入工具与 LuCI 管理插件（支持 OpenWrt 24.10 IPK 与 25.12 APK）。项目通过 TC eBPF 观测与构造假数据包（observer.bpf.c / builder.bpf.c），结合用户态守护进程与 rpcd / LuCI 前端，实现 TCP 握手阶段与 UDP 初期报文的协议特征伪装及载荷管理。 

核心特性

•	TCP 握手阶段伪装与载荷抓取： 

  o	支持主动连接、被动连接或双向触发，支持 HTTP、TLS 与自定义二进制载荷文件（单文件大小限制 1 ~ 1200 字节）。 
  
  o	内置常用域名预设（如测速与云盘域名），支持手动输入、新增与删除预设。 
  
  o	支持对目标域名/端口执行连通性测试与本地首包捕获（HTTPS 提取 TLS ClientHello 首个完整 Record；HTTP 构造 HTTP/1.1 请求头载荷），并自动存入 /etc/fakeflow/payloads/。 
  
  o	支持 TCP Fast Open（TFO）处理（剥离首个 SYN 中的 kind 34 替换为 NOP，或保留 TFO）与每次握手最大注入批数限制。 
  
•	UDP 初期报文伪装与载荷模拟： 

  o	支持仅出站（egress）或双向（both）触发，支持 SIP URI 伪装或自定义二进制载荷文件（1 ~ 1200 字节）。 
  
  o	内置常用 SIP URI 预设，支持手动输入及预设增删。 
  
  o	支持本地模拟生成两类 UDP 载荷模板并加入候选列表： 
  
•	候选二进制载荷列表管理： 

  o	TCP 与 UDP 设置页均提供候选载荷列表（扫描 /etc/fakeflow/payloads/*.bin），支持标注当前使用中状态、一键选用（自动切换载荷类型为自定义文件并填入路径）以及删除不需要的载荷文件。 
  
•	注入与运行参数精细控制： 

  o	支持配置 TTL / Hop Limit、每批副本数、对端跳数估算与动态跳数比例、每接口每秒发包上限、突发额度、私网对端开关，以及 TCP/UDP 流表容量与租约时间。
  
•	LuCI 界面集成： 

  o	注册于 LuCI “网络 (Network) -> FakeFlow” 菜单下，提供服务启停、重启、表单校验、TOML 预览、实时统计计数器与运行日志查看。 

