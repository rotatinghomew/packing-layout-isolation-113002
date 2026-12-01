# 瓶标排版工位

在 Linux 上反复领取排版工单，把承包商排版程序放进 seccomp + Landlock 隔离
环境中实际运行，并且只交付经过验收的完整成品组。资料中的产地、报价及批次均为
虚构。

## 运行环境

Linux x86_64、Python 3.11，无第三方 Python 包。依赖非特权可用的 Landlock
（需 ABI ≥ 4，本机为 ABI 8）与 seccomp。先查看环境能力并验证已有排版程序：

```sh
python3 -m support.probe
python3 -m unittest discover -s tests -v
```

## 隔离自检（真实进程效果，非合成回执）

```sh
python3 -m labelstation.cli --work-root ./run selfcheck
```

会在真实子进程中验证：授权目录之外的读/写被拒绝、IPv4/IPv6/unshare/mount
触发杀死、AF_UNIX 与私有工作空间写正常。任一断言失败即拒绝运行任何排版程序。

## 当班操作

```sh
# 1. 导入清单中的全部工单
python3 -m labelstation.cli --work-root ./run admit

# 2. 循环领单（自动跳过撤回素材、等待暂不可确认的版本）
python3 -m labelstation.cli --work-root ./run loop --interval 0.2

# 只跑一张工单（delay_ms 由排版程序的可选子进程参数控制，经 once 不暴露，
# 需要子进程延迟写时由调度循环以默认程序契约执行）
python3 -m labelstation.cli --work-root ./run once --ticket work-002 --revision 1

# 3. 查看在跑尝试、真正交付过的成品分组、当前可领指针
python3 -m labelstation.cli --work-root ./run status

# 4. 取消 / 换版 / 应用撤回 / 清理重开槽位
python3 -m labelstation.cli --work-root ./run cancel --ticket work-001 --revision 1
python3 -m labelstation.cli --work-root ./run replace --ticket work-001 --old-revision 1 --new-revision 2
python3 -m labelstation.cli --work-root ./run revoke
python3 -m labelstation.cli --work-root ./run cleanup --ticket work-002 --revision 1
```

## 目录结构

- `labelstation/sandbox.py`：seccomp（无 JA 线性 BPF）+ Landlock 隔离原语。
- `labelstation/runner.py`：先进入隔离并自检，再以 runpy 运行承包商程序。
- `labelstation/supervisor.py`：进程组、pidfd 存活判定、超时/取消杀整组、
  确认无后代后才回收。
- `labelstation/materials.py` / `manifest.py`：素材哈希确认、版本固定、撤回
  与承包商授权边界。
- `labelstation/delivery.py`：完整成品组验收、槽位互斥、原子交付、撤回停发。
- `labelstation/engine.py` / `state.py`：编排、状态机、持久化与崩溃恢复。
- `labelstation/sandbox_probe.py`：隔离端到端自检。
- `tests/`：隔离、素材、引擎、对抗性承包商程序的真实运行测试。

设计细节、实测到的运行时约束（BPF JA、seccomp 动作、Landlock execve 等）见
[`docs/architecture.md`](docs/architecture.md)。文件与素材契约见
[`docs/print-contract.md`](docs/print-contract.md)。
