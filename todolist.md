# Datacloak Todo List

## 1. 目标定义

### 产品目标
- 做一个离线运行的敏感信息扫描与脱敏辅助工具。
- 支持扫描项目目录、配置文件、常见文档文件，以及数据库结构和可控范围内的数据样本。
- 用本地配置文件定义“哪些内容算敏感”，避免把判断逻辑写死在代码里。
- 后续支持基于规则、统计特征、命名实体识别和现成 PII 框架的组合识别。

### 非目标
- 不做联网服务，不依赖在线大模型或云端分类接口。
- 首版不追求“零误报/零漏报”，重点是可配置、可解释、可扩展。
- 首版不做复杂 UI，优先 CLI + JSON/Markdown 报告。

## 2. MVP 范围

### 优先支持的数据源
- 项目目录和指定目录递归扫描。
- `.env`、`.env.*`、`.ini`、`.properties`、`.json`、`.yaml`、`.yml`、`.toml`。
- 源代码和纯文本文件：`.py`、`.js`、`.ts`、`.java`、`.go`、`.md`、`.txt`、`.csv`。
- 文档文件：`.docx`、`.pdf`。

### MVP 检测能力
- 文件名和路径规则匹配。
- 键名规则匹配，比如 `password`、`secret`、`token`、`api_key`。
- 正则匹配，比如手机号、身份证号、邮箱、Access Key、JWT、私钥头。
- 高熵字符串检测，用于发现疑似密钥或随机 token。
- 上下文关键词匹配，比如“客户姓名”“银行卡”“身份证”“薪资”等。
- 结果分级：`low` / `medium` / `high` / `critical`。

### MVP 输出能力
- CLI 汇总输出。
- JSON 报告。
- Markdown 报告。
- 可选的脱敏预览，不直接覆盖原文件。
- fake data 副本输出，并明确告知输出目录和生成摘要。

## 3. 推荐总体架构

### 3.1 扫描流程
1. 文件发现：遍历目录，按 include/exclude 和大小限制筛选文件。
2. 类型识别：根据扩展名、MIME、内容特征决定用哪个 extractor。
3. 内容抽取：把文件变成统一的文本块或结构化键值对。
4. 规则检测：路径规则、键名规则、正则规则、熵规则、上下文规则。
5. 可选增强检测：Presidio / spaCy / 自定义 recognizer。
6. 结果聚合：去重、合并、打分、标记风险等级。
7. 报告输出：终端、JSON、Markdown、后续 HTML。

### 3.2 建议模块
- `datacloak.config`
  - 配置加载、校验、默认值。
- `datacloak.discovery`
  - 目录遍历、文件过滤、扩展名识别。
- `datacloak.extractors`
  - 文本、配置文件、文档、数据库等 extractor。
- `datacloak.detectors`
  - 规则检测器、熵检测器、PII 检测器。
- `datacloak.models`
  - 扫描结果、命中项、证据片段、风险等级等数据模型。
- `datacloak.reporters`
  - CLI、JSON、Markdown 输出。
- `datacloak.masking`
  - 脱敏和 fake data 生成。
- `datacloak.db`
  - 数据库元数据读取、关系分析、fake db 生成。

## 4. 配置文件设计

### 4.1 配置原则
- 检测逻辑配置化，不把“敏感定义”硬编码。
- 支持项目级覆盖，便于适配不同行业和数据域。
- 支持关闭误报规则、补充组织内部规则。

### 4.2 配置项草案
- 扫描范围
  - include paths
  - exclude paths
  - include extensions
  - max file size
- 路径规则
  - 命中某些目录或文件名直接加权
- 键名规则
  - 针对 `.env`、JSON、YAML、表字段名等
- 内容规则
  - regex
  - keyword dictionary
  - entropy threshold
- PII 规则
  - 启用哪些 recognizer
  - 哪些实体类型算敏感
- 报告规则
  - 风险等级阈值
  - 是否输出证据片段
- 脱敏规则
  - 不同实体的 mask 方式
- 数据库规则
  - 连接信息
  - schema include/exclude
  - 是否允许抽样数据

### 4.3 配置样例草案
```yaml
scan:
  include_paths:
    - .
  exclude_paths:
    - .git
    - .venv
    - node_modules
  include_extensions:
    - .env
    - .json
    - .yaml
    - .yml
    - .toml
    - .py
    - .md
    - .txt
    - .docx
    - .pdf
  max_file_size_mb: 20

rules:
  sensitive_keys:
    - password
    - passwd
    - secret
    - token
    - api_key
    - access_key
    - private_key
  regexes:
    - name: jwt
      pattern: "eyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9._-]+\\.[A-Za-z0-9._-]+"
      severity: high
    - name: private_key
      pattern: "-----BEGIN (RSA|EC|DSA|OPENSSH|PGP) PRIVATE KEY-----"
      severity: critical
  entropy:
    min_length: 20
    threshold: 4.0

pii:
  enable_presidio: false
  entity_types:
    - PERSON
    - PHONE_NUMBER
    - EMAIL_ADDRESS
    - IBAN_CODE

database:
  enable: false
  sample_rows: 20
  allow_data_sampling: false
```

## 5. 技术选型建议

### 核心实现
- 语言：Python。
- CLI：首版继续用 `argparse` 即可，后续可切到 `Typer`。
- 配置校验：`pydantic` 或 `pydantic-settings`。
- 日志：标准库 `logging`。

### 文档读取
- `.docx`：`python-docx`。
- `.pdf`：优先 `PyMuPDF`，必要时补 `pypdf` 作为兜底。
- 后续可扩展：`openpyxl` 支持 `.xlsx`。
- OCR 作为后续项，必要时接 `Tesseract`。

### 敏感信息识别
- 规则引擎：自研，负责路径、键名、正则、关键词、熵值检测。
- 微软开源框架：`Presidio`，适合作为可插拔增强层。
- NER：如果做中英文离线识别，可选本地 `spaCy` 模型。
- 说明：Presidio 本身适合 PII 识别，但首版不应把它当作唯一核心能力，规则引擎仍然要自己掌握。

### 数据库能力
- 元数据读取：`SQLAlchemy` Inspector / Reflection。
- 关系识别：主键、外键、索引、唯一约束。
- fake 数据：`Faker`。
- fake db 落地：优先生成 `SQLite`。

## 6. 命令行设计草案

- `datacloak init-config`
  - 生成默认配置文件。
- `datacloak scan path --input <dir> --config <file>`
  - 扫描目录或单个文件。
- `datacloak scan db --dsn <dsn> --config <file>`
  - 扫描数据库结构和可选抽样数据。
- `datacloak report --input <json> --format markdown`
  - 基于扫描结果生成报告。
- `datacloak mask --input <file> --output <file>`
  - 对文件执行脱敏输出。
- `datacloak fake-db --dsn <source> --output <sqlite>`
  - 读取源数据库结构并生成本地 fake sqlite。
- `datacloak fake-copy --input <dir> --output <dir> --config <file>`
  - 生成目录级 fake data 副本，并输出副本位置。

## 6.1 输出物定义

### 扫描报告至少应包含
- 扫描目标路径或数据源标识。
- 扫描时间、工具版本、配置文件路径。
- 总文件数、命中文件数、命中条目数。
- 风险等级分布统计。
- 每个高风险文件的独立条目。

### 每个风险文件条目应包含
- 文件路径。
- 文件类型。
- 风险总分和风险等级。
- 命中规则列表。
- 具体风险内容摘要。
- 证据位置。
  - 文本文件：行号、列号、片段。
  - `docx` / `pdf`：页码、段落或文本块片段。
  - 数据库：schema、table、column、可选 sample value。

### 每个命中项应包含
- `rule_id`
- `category`
- `severity`
- `confidence`
- `matched_text` 的脱敏预览
- `reason`
- `suggestion`

### fake data 副本输出应包含
- 副本输出路径。
- 生成模式。
  - 目录副本
  - 单文件脱敏副本
  - fake sqlite
- 原始输入和输出映射关系。
- 哪些文件被复制但未改写。
- 哪些文件被脱敏或伪造。
- 哪些文件因为格式不支持或解析失败而跳过。

### 终端输出建议
- 扫描完成后打印摘要。
- 如果生成报告，打印报告文件路径。
- 如果生成 fake 副本，明确打印副本所在目录或 sqlite 文件路径。
- 如果有失败或跳过项，打印数量和原因分类。

## 7. 分阶段待办

### Phase 0: 项目骨架
- [ ] 明确包结构和模块边界。
- [ ] 建立基础数据模型：`ScanTarget`、`Finding`、`Evidence`、`Report`。
- [ ] 设计错误码和 CLI 退出码。
- [ ] 建立 `tests/`、`fixtures/`、`examples/` 目录。

### Phase 1: 配置系统
- [ ] 设计 `config.yaml` 结构。
- [ ] 编写配置加载和 schema 校验。
- [ ] 提供默认配置模板。
- [ ] 支持规则覆盖和禁用。

### Phase 2: 文件发现与基础扫描
- [ ] 实现目录遍历和文件过滤。
- [ ] 支持 include / exclude / 扩展名过滤 / 文件大小限制。
- [ ] 识别 `.env` 和常见配置文件。
- [ ] 将键值对和文本统一为标准输入格式。

### Phase 3: 规则引擎 MVP
- [ ] 路径命中规则。
- [ ] 文件名命中规则。
- [ ] 键名命中规则。
- [ ] 正则命中规则。
- [ ] 高熵字符串检测。
- [ ] 上下文关键词检测。
- [ ] 风险评分和等级归一化。

### Phase 4: 文档内容读取
- [ ] `docx` 文本提取。
- [ ] `pdf` 文本提取。
- [ ] 处理分页和段落位置信息，便于报告定位。
- [ ] 识别“不可抽取文本”的情况并提示 OCR 需求。

### Phase 5: 报告与脱敏
- [ ] CLI 摘要输出。
- [ ] JSON 报告。
- [ ] Markdown 报告。
- [ ] 定义报告 schema，确保文件级和命中项级结构稳定。
- [ ] 局部证据片段截断与脱敏显示。
- [ ] 文件级脱敏输出，不覆盖原始文件。
- [ ] 扫描完成后输出报告路径和产物路径。

### Phase 6: Presidio / NER 增强
- [ ] 以可选依赖方式集成 Presidio Analyzer。
- [ ] 支持从配置文件启用或禁用 recognizer。
- [ ] 支持自定义 recognizer，把内部词典和正则接进去。
- [ ] 评估中文实体识别效果，必要时接本地 spaCy 模型。

### Phase 7: 数据库结构扫描
- [ ] 支持通过 DSN 连接数据库。
- [ ] 读取 schema、table、column、pk、fk、index、unique constraint。
- [ ] 基于表名和字段名做敏感性判断。
- [ ] 输出表关系图所需的数据结构。
- [ ] 可选抽样少量数据做值级别检测，并提供显式开关。

### Phase 8: fake db 生成
- [ ] 设计“字段类型 / 字段名 -> Faker provider”映射。
- [ ] 生成保持 schema 结构的 SQLite 数据库。
- [ ] 尽量保留主键、外键和唯一约束。
- [ ] 支持固定随机种子，确保结果可复现。
- [ ] 处理无法自动映射的字段，允许配置 override。
- [ ] 输出 fake sqlite 路径和生成摘要。

### Phase 8.5: fake 副本输出
- [ ] 设计目录级 fake copy 流程。
- [ ] 支持把可解析文本文件输出为脱敏副本。
- [ ] 对不可安全改写的文件执行“原样复制 + 风险提示”策略。
- [ ] 生成 `manifest.json`，记录输入输出映射和处理状态。
- [ ] 在终端和报告中明确提示副本位置。

### Phase 9: 测试与工程化
- [ ] 为规则引擎写单元测试。
- [ ] 为 extractor 写样本测试，覆盖 `.env`、JSON、YAML、DOCX、PDF。
- [ ] 为数据库反射和 fake db 生成写集成测试。
- [ ] 评估大目录扫描性能和并发策略。
- [ ] 补充 README、示例配置和示例报告。

## 8. 数据库模块的关键难点

- 数据库连接类型差异大，需要先明确首批支持范围。
- 仅扫描 schema 和扫描真实数据，风险级别完全不同，必须通过开关分离。
- 表结构敏感性识别相对简单，值级别识别容易带来误报和性能问题。
- fake 数据生成不能只看字段类型，还要结合字段名、约束和表关系。
- 外键链路会影响插入顺序，需要构建依赖拓扑。

## 9. 建议的实现顺序

1. 先做目录扫描 MVP，不碰数据库。
2. 先做规则引擎，再接 Presidio，不要反过来。
3. 先支持文本和配置文件，再补 `.docx` 和 `.pdf`。
4. 报告输出先做 JSON，再做 Markdown。
5. 数据库部分先做 schema introspection，再做 fake sqlite。
6. 最后再考虑 OCR、HTML 报告和更多文件类型。

## 10. 首版验收标准

- 能通过配置文件定义敏感键名、正则和路径规则。
- 能扫描一个项目目录并输出结构化 JSON 报告。
- 能识别 `.env`、JSON、YAML、源码、`docx`、`pdf` 中的基础敏感内容。
- 能输出命中的文件、位置、规则名、风险等级和证据片段。
- 能对数据库做基础 schema 扫描。
- 能从一个数据库 schema 生成一个本地 SQLite fake db 原型。
- 能生成 fake data 副本，并明确告知用户副本路径和处理清单。
