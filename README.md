# 隐私合规（privacy-compliance）

面向中小企业的**合规自查**工具：输入数据流台账与制度记录，输出「数据处理整改行动清单」。
它做的是风险体检，不出法律意见，也不替代监管认定。

阶段 C 起，运行时模型按「先查只读工具、再写风险说明与整改行动」的协议工作：最多 5 步，每步只查一个证据工具；final 必须通过等级、顺序、覆盖与数字门禁，确认时重放工具结果比对 SHA。

## 做什么

1. **程序先算**：按数据流关口识别适用检查项（个保法 / GDPR 双口径，26 项），
   核对证据单元，给出状态（已具备 / 部分 / 缺失）、等级、阻断标记、风险分与结论。
2. **程序定顺序**：按 P1/P2/P3 与依赖关系（告知先于同意、影响评估先于出境、
   负责人先于事件响应等）生成顺序约束，模型不得违反。
3. **模型后写**：运行时模型在给定事实内写风险点、整改行动详情与沟通话术，
   经七类门禁校验后才可确认保存。
4. **人工确认**：行动详情可改写，改写后重跑同一套门禁并留痕；
   确认时重算输入、硬事实、模型输出三段摘要并核对确认版哈希。

## 快速开始

```bash
uv venv .venv && uv pip install -e ".[dev]"
.venv/bin/privacy_compliance doctor
.venv/bin/privacy_compliance intake -i examples/privacy-compliance-case.json -o facts.json
export LLM_BASE_URL=... LLM_MODEL=... LLM_API_KEY=...
.venv/bin/privacy_compliance review -i examples/privacy-compliance-case.json -o bundle.json
.venv/bin/privacy_compliance confirm -i examples/privacy-compliance-case.json \
  -b bundle.json -o record.json
.venv/bin/privacy_compliance export -a <assessment_id> -f md -o assessment.md
```

未配置模型时 `review` 以退出码 3 失败且不写文件；模型调用失败为 4，
输出不合规为 5，输入非法为 2。

## Web 工作台

```bash
uvicorn privacy_compliance.iface.web:app --port 8768
```

三步：载入数据流 → 生成行动清单（可改写详情）→ 确认并导出。
端点包括 `/api/intake`、`/api/review`、`/api/review/edit`、`/api/confirm`、
`/api/assessments/{id}` 与 `json`/`md` 导出。

## 输入与产物

- 输入：组织信息（法域、主体数量、负责人、事件预案等）、数据流（主体、类别、
  合法性基础、接收方、跨境、留存、自动化决策、安全措施）、制度清单、来源版本。
- 产物：检查项总览、缺口证据、优先级与顺序约束、整改行动清单、风险点批注、
  整改话术、摘要与边界。

## 边界

- 硬条件（检查项适用、状态、等级、风险分、顺序）由程序计算，模型不能改写。
- 模型输出必须通过键集、等级、流集合、顺序、覆盖、数字与措辞七类门禁。
- 样例为合成数据；正式使用须替换为授权数据并标注来源版本。
- 本工具不构成法律意见。

## 开发

```bash
ruff check .
pytest -q
```

CI 在 Python 3.10 / 3.12 双版本运行 Lint、测试、wheel 外置安装、未配置模型失败
与 Web 启动冒烟，并上传 JUnit 与合成 HTTP 证据。

Genevieve Archer · GitHub @wushiyi105-jpg · JohnAbuhl@outlook.com
