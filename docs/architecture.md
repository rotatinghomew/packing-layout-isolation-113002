# 排版工位隔离与编排设计

## 目标与威胁模型

加工点允许承包商交付自己的瓶标排版程序。工位要反复领取工单、实际运行这些
程序，但只能让它们：

- 读取本次工单授权版本的素材与必要运行文件；
- 更改本次尝试私有的工作空间；
- 交出经过验收的完整成品组。

承包商程序及其 fork 的所有后代都不可信。需要防住：读取报价底稿或其它工单
成品、联网、通过硬链接/符号链接别名绕过路径限制、继承文件描述符或环境变量、
用 mount/unshare/setns 等脱离沙箱、坏模板卡死、半成品被提前宣布可领。

## 隔离设施（labelstation/sandbox.py）

本环境无用户命名空间（`unshare` 返回 EPERM），但 Landlock ABI 8 与 seccomp
对非特权进程可用。隔离由两层叠加，任一层无法确认生效即抛 `SandlockError`
（runner 退出码 71），绝不退化为普通进程继续运行。

### seccomp（BPF）

- 线性 JEQ 链过滤器（本运行时会错误处理无条件跳转 JA，已在测试中固化“过滤器
  不得包含 JA”）。
- 杀死类系统调用：`mount/umount2/pivot_root/chroot`、`unshare/setns/clone3`、
  `open_by_handle_at/name_to_handle_at`、`io_uring_setup/userfaultfd`、
  模块加载、`set*id`、`socketcall`。
- `socket`/`socketpair` 检查 family 参数，阻断 `AF_INET/AF_INET6/AF_NETLINK/
  AF_PACKET`；保留 `AF_UNIX`（Python 运行时需要，且配合 Landlock 无法触达
  授权目录之外）。
- 本运行时下 seccomp 的 ERRNO/USER_NOTIF 动作表现为 SIGSEGV，因此拒绝动作
  统一用 `SECCOMP_RET_KILL_PROCESS`（实测为 SIGSYS）：越权即终止，失败即关。

### Landlock（ABI ≥ 4）

- 文件系统默认拒绝。只读授权解释器/标准库目录、runner 包目录、承包商程序
  所在目录、本次 attempt 私有 input；可写授权仅限私有 work 与保留目录。
  不授权整个项目根，因此仓内报价底稿等资料不可达（有对抗性测试）。
- 规则集声明 TCP bind/connect 权限但不加任何端口规则，于是所有 TCP 被拒。
- 同一物理内容的别名：符号链接解析到授权目录之外即被拒；硬链接按解析路径
  授权。工位另外把素材**复制进私有 input 并只授权该目录**，从根上切断与共享
  位置的 inode 别名，私有副本之外的原始路径不可读。
- 本环境 Landlock 对 `execve` 一律拒绝（实测，与 AppArmor 无关的限制前后基线
  对比确认）。因此 Python 承包商程序在沙箱内以 `runpy` 同进程执行，
  seccomp/Landlock 对当前进程及其全部后代继续生效；请求非 Python 可执行
  程序时失败即关。

### 描述符、环境与网络

- 子进程 `close_fds=True`，runner 再兜底关闭 3 以上的描述符。
- 环境变量白名单（PATH/LANG/LC_ALL/PYTHON* 少量项），清掉工单内部信息。
- 网络在 seccomp（IPv4/IPv6/netlink/packet 套接字）与 Landlock（TCP）两层封死。

## 素材版本固定（labelstation/materials.py, manifest.py）

授权以（工单、承包商、素材名、版本、SHA-256）为准。执行前按哈希重新确认共享
路径字节：一致才以内容寻址 blob 固化进工位私有库；路径缺失或哈希不符抛
`MaterialUnavailable`，调度器**等待而非失败**；撤回版本不允许新确认，但已固化
blob 保留供追查。每次执行再把 blob 复制进 attempt 私有只读 input。
非 `shared` 素材只允许归属承包商本人，跨承包商引用在清单加载时即拒绝。

## 进程监督与成品交付（supervisor.py, delivery.py, engine.py）

- 每个 attempt 以新进程组启动**唯一一个** runner，引擎持 `Handle`，不重复
  启动；用 pidfd+ppoll 判活，避免 PID 复用误判。
- 主进程退出后仍轮询 `/proc` 确认整个进程组静止，才可能验收；等待静止同样
  受 deadline 约束，超时/取消杀整组并确认无成员残留。有后代在写成品时绝不
  报告完成。
- 成品只按完整 `output_group` 验收（成员齐全且非空），内部调试文件不影响
  验收但随交付保留；半组一律拒收。
- 槽位用文件锁互斥，并行重试抢不到锁即失败，不会出现一个槽位两份可领成品。
- 交付为“暂存目录 → 原子 rename 成版本化目录”，再更新 CURRENT 指针；半成品
  不会出现在交付区。每个工单修订独立目录树，撤回旧工单的清理不触及新成品。

## 撤回、取消、换版与恢复

- 撤回：运行中的尝试先停并确认退出，删除槽位 CURRENT 指针停止交付；已实际
  领取的交付目录与 `delivery.json` 记录保留可追查。
- 取消/换版：置取消事件并杀整组，确认静止后落 CANCELLED；换版只清理旧修订
  自己的 attempt 目录，新修订独立继续。
- 重启恢复：重放事件日志 + 快照。崩溃时仍 RUNNING 的尝试，进程不在则标
  UNKNOWN，进程还在（孤儿）则终止后标 UNKNOWN，绝不冒充成功。
- 清理只在无 RUNNING 尝试时允许，返回槽位是否可重开。

## 自检（labelstation/sandbox_probe.py，CLI `selfcheck`）

在真实子进程里逐条验证授权外读/写被 EACCES、IPv4/IPv6/unshare/mount 被
SIGSYS、AF_UNIX 与工作空间写正常，全部观察真实进程退出/信号与文件效果，
不接受任何合成成功回执；任一失败则禁止运行排版程序。
