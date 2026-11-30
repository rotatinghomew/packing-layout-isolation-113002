# 瓶标排版工位

生产工单、多个版次的合成素材和承包商正常排版程序。资料中的产地、报价及批次均为虚构。

## 运行

环境为 Linux x86_64、Python 3.11，无第三方 Python 包。查看运行环境并验证已有排版程序。

```sh
python3 -m support.probe
python3 -m unittest discover -s tests -v
```

测试在新的临时工作区执行 `support/layout.py`，检查程序主进程直接写成品以及子进程延迟写成品的正常行为。文件与素材记录的详细格式见 `docs/print-contract.md`。
