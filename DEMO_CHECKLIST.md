# 最小答辩演示清单

## 一、演示前 2 分钟检查
1. 运行：`python health_check.py`
2. 确认输出中没有 `FAIL`
3. 启动：`python receiver.py`
4. 启动：`streamlit run app.py`
5. 打开浏览器中的 Streamlit 页面

## 二、建议演示顺序
1. **系统总览**
   - 说明系统链路：`Filebeat / Logstash -> Receiver -> Dispatcher + Parsers -> CSV / Failed Logs / Drain`
   - 展示顶部指标卡和整体处理规模

2. **原始日志接收**
   - 证明日志已经被接收器成功保存
   - 可用 `log_type`、`user`、关键词做筛选

3. **结构化结果展示**
   - 依次展示 `Logon / File / HTTP / Email`
   - 强调成功解析后会进入标准 CSV

4. **解析失败与 Drain 聚类**
   - 重点讲失败日志不会直接丢弃
   - 展示 `failed_to_parse.jsonl` 和 `drain_cluster_stats.csv`
   - 说明该页面用于辅助后续规则扩展

5. **日志类型明细**
   - 展示不同类型的成功数、失败数、成功率
   - 强调该页可用于发现规则覆盖不足

6. **运行状态与配置**
   - 展示关键路径、文件状态和当前 fallback backend
   - 体现系统工程完整性

## 三、建议现场重点话术
- 成功解析日志：进入标准结构化 CSV
- 未识别或解析失败日志：进入失败日志池并送入 Drain 聚类
- 页面只读现有输出文件，不影响主处理流程
- 项目已提供 `health_check.py` 进行答辩前快速自检

## 四、现场若数据较多
- 优先使用筛选条件，不建议直接滚动全量日志
- 原始日志页和失败日志页已经做了限流与分页
- 结构化结果页默认展示最近记录，更适合截图与演示
