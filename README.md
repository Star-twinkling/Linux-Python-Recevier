## 依赖安装
```bash
pip install -r requirements.txt
```

### 1. 启动日志接收器
```bash
python receiver.py
```
默认监听本机 `5000` 端口，并将原始日志追加保存到 `data/raw/data.txt`。

### 2. 启动本地可视化页面
```bash
python -m streamlit run app.py
```
页面用于展示原始日志接收情况、结构化结果、失败日志池、Drain 聚类结果、运行状态与配置等内容。