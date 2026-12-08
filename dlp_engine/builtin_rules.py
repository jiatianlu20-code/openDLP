"""Built-in Chinese domestic compliance & enterprise sensitive entity catalog.

Covers 26 sensitive entity types aligned with:
- 《个人信息保护法 (PIPL)》
- JR/T 0197 《金融数据安全 数据安全分级指南》
- 《数据安全法》 / 等保 2.0 政企标密
- 企业研发与 AI 防泄密（密钥/Token/数据库凭据/私钥）

All regexes use ASCII lookaround boundaries ((?<![A-Za-z0-9]) ... (?![A-Za-z0-9]))
instead of `\\b`, ensuring reliable extraction inside mixed Chinese-ASCII prose
such as "身份证号110101199003071234请查收".
"""

from __future__ import annotations

from typing import List

from dlp_engine.models import SensitiveRuleSpec

_ND = r"(?<!\d)"
_ND_END = r"(?!\d)"
_NA = r"(?<![A-Za-z0-9_])"
_NA_END = r"(?![A-Za-z0-9_])"


def get_builtin_rules() -> List[SensitiveRuleSpec]:
    return [
        # ---------------- PIPL 个人敏感信息与一般个人信息 ----------------
        SensitiveRuleSpec(
            code="ID_CARD",
            name="中国居民身份证号",
            category="PIPL",
            level="L4",
            patterns=[
                rf"{_ND}[1-9]\d{{5}}(?:19|20)\d{{2}}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{{3}}[0-9Xx](?![0-9A-Za-z])"
            ],
            validator="cn_id_card",
            context_positive=["身份证", "证件号", "身份号", "户籍", "公民身份", "ID"],
            context_negative=["订单", "流水", "运单", "示例", "模板"],
            base_confidence=0.95,
            mask_keep_head=6,
            mask_keep_tail=4,
            description="18位中国大陆居民身份证号码，内置 GB 11643 校验位与出生日期合法性校验",
            compliance_refs=["个保法-敏感个人信息", "JR/T 0197-3级", "等保2.0"],
        ),
        SensitiveRuleSpec(
            code="PASSPORT",
            name="中国护照号码",
            category="PIPL",
            level="L4",
            patterns=[
                rf"{_NA}(?:E[A-HJ-NP-Z0-9]\d{{7}}|G\d{{8}}|P\d{{7}}|S\d{{7,8}}|D\d{{7,8}}){_NA_END}"
            ],
            context_positive=["护照", "出入境", "签证", "passport", "证件"],
            context_negative=["订单", "型号", "批次"],
            base_confidence=0.78,
            mask_keep_head=2,
            mask_keep_tail=3,
            description="中国因私/因公电子护照号码（E/G/P/S/D开头）",
            compliance_refs=["个保法-敏感个人信息", "JR/T 0197-3级"],
        ),
        SensitiveRuleSpec(
            code="HK_MO_TW_PASS",
            name="港澳台居民来往通行证",
            category="PIPL",
            level="L3",
            patterns=[
                rf"{_NA}(?:[HM]\d{{8}}(?:\d{{2}})?|C[A-Z0-9]\d{{7}}){_NA_END}"
            ],
            context_positive=["通行证", "港澳", "回乡证", "台胞证", "证件号"],
            base_confidence=0.75,
            mask_keep_head=2,
            mask_keep_tail=3,
            description="港澳居民来往内地通行证与往来港澳通行证",
            compliance_refs=["个保法-敏感个人信息"],
        ),
        SensitiveRuleSpec(
            code="MOBILE_PHONE",
            name="中国大陆手机号",
            category="PIPL",
            level="L3",
            patterns=[
                rf"{_ND}(?:(?:\(\+86\)|\+86)\s?)?1[3-9]\d(?:\d{{8}}|-\d{{4}}-\d{{4}}){_ND_END}"
            ],
            validator="mobile_phone",
            context_positive=["手机", "电话", "联系", "号码", "tel", "mobile", "微信"],
            context_negative=["时间戳", "订单号", "编号"],
            base_confidence=0.90,
            mask_keep_head=3,
            mask_keep_tail=4,
            description="11位中国大陆移动电话号码（含 +86 及横线分隔格式），内置运营商号段校验",
            compliance_refs=["个保法-个人信息", "JR/T 0197-2级"],
        ),
        SensitiveRuleSpec(
            code="TELEPHONE",
            name="固定电话号码",
            category="PIPL",
            level="L2",
            patterns=[
                rf"{_ND}(?:\(0\d{{2,3}}\)|0\d{{2,3}})[-\s]\d{{7,8}}{_ND_END}"
            ],
            validator="telephone",
            context_positive=["座机", "固话", "电话", "传真", "热线"],
            base_confidence=0.84,
            mask_keep_head=4,
            mask_keep_tail=2,
            description="带国内区号的固定电话号码",
            compliance_refs=["个保法-个人信息"],
        ),
        SensitiveRuleSpec(
            code="EMAIL",
            name="电子邮箱地址",
            category="PIPL",
            level="L2",
            patterns=[
                r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]+\.[A-Za-z]{2,12}(?![A-Za-z0-9._%+-])"
            ],
            context_positive=["邮箱", "邮件", "email", "mail", "联系"],
            base_confidence=0.92,
            mask_keep_head=2,
            mask_keep_tail=6,
            description="标准电子邮件地址",
            compliance_refs=["个保法-个人信息"],
        ),
        SensitiveRuleSpec(
            code="LICENSE_PLATE",
            name="中国机动车车牌号",
            category="PIPL",
            level="L2",
            patterns=[
                r"[京津沪渝冀豫云辽黑湘皖鲁新苏浙赣鄂桂甘晋蒙陕吉闽贵粤青藏川宁琼][A-HJ-NP-Z][·•-]?[A-HJ-NP-Z0-9]{4,5}[A-HJ-NP-Z0-9挂学警港澳](?![A-Za-z0-9])"
            ],
            context_positive=["车牌", "车辆", "机动车", "违章", "驾驶"],
            base_confidence=0.90,
            mask_keep_head=2,
            mask_keep_tail=2,
            description="普通蓝牌、黄牌及新能源绿牌车牌号码",
            compliance_refs=["个保法-行踪轨迹相关"],
        ),
        SensitiveRuleSpec(
            code="CN_ADDRESS",
            name="中国详细住址",
            category="PIPL",
            level="L3",
            patterns=[
                r"(?:北京|天津|上海|重庆|河北|山西|辽宁|吉林|黑龙江|江苏|浙江|安徽|福建|江西|山东|河南|湖北|湖南|广东|海南|四川|贵州|云南|陕西|甘肃|青海|内蒙古|广西|西藏|宁夏|新疆)(?:省|市|自治区)?[\u4e00-\u9fa5]{1,10}(?:市|区|县|州)[\u4e00-\u9fa5A-Za-z0-9]{2,20}(?:路|街|道|巷|村|镇|大道|社区|小区|广场)[\u4e00-\u9fa5A-Za-z0-9#-]{1,16}(?:号|栋|单元|室|楼)"
            ],
            context_positive=["住址", "地址", "收货", "家庭", "户籍"],
            base_confidence=0.86,
            mask_keep_head=6,
            mask_keep_tail=2,
            description="含省/市/区/街道门牌号的精准家庭或办公地址",
            compliance_refs=["个保法-个人信息", "JR/T 0197-2级"],
        ),
        SensitiveRuleSpec(
            code="MEDICAL_INFO",
            name="医疗健康与病历敏感信息",
            category="PIPL",
            level="L4",
            keywords=[
                "住院病历", "门诊病历", "临床诊断", "病理报告", "体检报告",
                "基因检测", "HIV阳性", "乙肝表面抗原", "精神疾病诊断", "医保卡号",
            ],
            context_positive=["患者", "病历", "医院", "诊断", "科室", "主治"],
            base_confidence=0.85,
            mask_keep_head=2,
            mask_keep_tail=2,
            description="《个保法》第二十八条明确定义的医疗健康敏感个人信息特征",
            compliance_refs=["个保法-敏感个人信息(医疗健康)"],
        ),
        SensitiveRuleSpec(
            code="BIOMETRIC_KEYWORD",
            name="生物识别特征数据标识",
            category="PIPL",
            level="L4",
            keywords=[
                "人脸特征值", "指纹模板", "声纹特征", "虹膜数据", "face_embedding", "fingerprint_template",
            ],
            context_positive=["生物识别", "活体", "特征向量", "采集"],
            base_confidence=0.88,
            mask_keep_head=2,
            mask_keep_tail=2,
            description="人脸、指纹、虹膜、声纹等生物识别敏感信息标识",
            compliance_refs=["个保法-敏感个人信息(生物识别)"],
        ),
        SensitiveRuleSpec(
            code="POSTCODE",
            name="中国邮政编码",
            category="PIPL",
            level="L1",
            patterns=[rf"(?:邮编|邮政编码)[：:\s]*([0-8]\d{{5}}){_ND_END}"],
            validator="postcode",
            context_positive=["邮编", "邮政编码", "寄件"],
            base_confidence=0.82,
            mask_keep_head=2,
            mask_keep_tail=2,
            description="带上下文标识的6位中国邮政编码",
            compliance_refs=["个保法-一般信息"],
        ),

        # ---------------- JR/T 0197 金融与商业财务数据 ----------------
        SensitiveRuleSpec(
            code="BANK_CARD",
            name="银行卡号（储蓄/信用卡）",
            category="FINANCE",
            level="L4",
            patterns=[
                rf"{_ND}(?:62\d{{14,17}}|4\d{{15}}|5[1-5]\d{{14}}|3[47]\d{{13}}|62\d{{2}}(?:[\s-]\d{{4}}){{3,4}}){_ND_END}"
            ],
            validator="bank_card",
            context_positive=["银行卡", "卡号", "储蓄卡", "信用卡", "开户行", "银联", "收款账号"],
            context_negative=["订单", "运单", "条码"],
            base_confidence=0.95,
            mask_keep_head=6,
            mask_keep_tail=4,
            description="银联/Visa/MasterCard 等 16-19 位银行卡号，内置 Luhn 校验算法防误报",
            compliance_refs=["JR/T 0197-3级", "个保法-金融账户", "PCI-DSS"],
        ),
        SensitiveRuleSpec(
            code="SOCIAL_CREDIT_CODE",
            name="统一社会信用代码",
            category="FINANCE",
            level="L2",
            patterns=[
                rf"{_NA}[159Y][1239][0-9]{{6}}[0-9A-HJ-NPQRTUWXY]{{10}}{_NA_END}"
            ],
            validator="social_credit_code",
            context_positive=["信用代码", "税号", "纳税人", "企业", "营业执照"],
            base_confidence=0.95,
            mask_keep_head=6,
            mask_keep_tail=4,
            description="18位企业法人统一社会信用代码，内置 GB 32100 校验码验证",
            compliance_refs=["数据安全法", "JR/T 0197-2级"],
        ),
        SensitiveRuleSpec(
            code="BANK_CVV",
            name="银行卡安全码 / 有效期",
            category="FINANCE",
            level="L4",
            patterns=[
                r"(?:CVV2?|CVC2?|安全码)[：:\s]*\d{3,4}(?!\d)"
            ],
            context_positive=["信用卡", "卡号", "有效期", "支付"],
            base_confidence=0.93,
            mask_keep_head=3,
            mask_keep_tail=0,
            description="信用卡 CVV/CVC 安全校验码（金融4级极高敏鉴权数据）",
            compliance_refs=["JR/T 0197-4级", "PCI-DSS"],
        ),
        SensitiveRuleSpec(
            code="SECURITIES_ACCOUNT",
            name="证券资金账号",
            category="FINANCE",
            level="L3",
            patterns=[
                r"(?:资金账号|证券账号|股东代码|客户号)[：:\s]*[A-Z0-9]{8,14}(?![A-Za-z0-9])"
            ],
            context_positive=["证券", "基金", "持仓", "委托", "交易"],
            base_confidence=0.88,
            mask_keep_head=4,
            mask_keep_tail=3,
            description="金融证券客户资金账号与股东代码",
            compliance_refs=["JR/T 0197-3级"],
        ),
        SensitiveRuleSpec(
            code="FINANCIAL_REPORT_SECRET",
            name="未公开财务报表与薪资机密",
            category="FINANCE",
            level="L3",
            keywords=[
                "未审计财报", "内部财务报表", "全员薪资表", "薪酬明细表", "年终奖发放方案",
                "核心客户报价单", "并购尽调报告", "利润表(内部)",
            ],
            context_positive=["财务", "薪酬", "机密", "严禁外传", "审计"],
            base_confidence=0.86,
            mask_keep_head=2,
            mask_keep_tail=2,
            description="涉及企业未公开财报、薪酬体系、客户底价与并购的核心商密标识",
            compliance_refs=["JR/T 0197-3级", "数据安全法-重要数据"],
        ),

        # ---------------- 数据安全法 / 等保 2.0 政企标密与网络资产 ----------------
        SensitiveRuleSpec(
            code="CLASSIFICATION_TOP_SECRET",
            name="高密级标识（绝密/机密/核心商密）",
            category="SECRET",
            level="L4",
            keywords=[
                "绝密★", "机密★", "核心商密", "一级商密", "绝密文件", "机密文件", "TOP SECRET", "严禁外发",
            ],
            context_positive=["密级", "保密期限", "分发范围", "内部"],
            base_confidence=0.95,
            mask_keep_head=2,
            mask_keep_tail=1,
            description="明确标注为绝密、机密或核心商密等级的文档标识",
            compliance_refs=["数据安全法-核心数据", "等保2.0", "保密管理规范"],
        ),
        SensitiveRuleSpec(
            code="CLASSIFICATION_INTERNAL",
            name="内部/秘密级文档标识",
            category="SECRET",
            level="L3",
            keywords=[
                "秘密★", "内部资料", "内部公开", "普通商密", "仅限内部传阅", "CONFIDENTIAL", "INTERNAL ONLY",
            ],
            context_positive=["密级", "禁止转发", "水印"],
            base_confidence=0.84,
            mask_keep_head=2,
            mask_keep_tail=1,
            description="标明秘密、仅限内部传阅或 Confidential 的受控文档标识",
            compliance_refs=["数据安全法-重要数据", "等保2.0"],
        ),
        SensitiveRuleSpec(
            code="GOV_DOC_NO",
            name="政企红头公文发文字号",
            category="SECRET",
            level="L3",
            patterns=[
                r"[\u4e00-\u9fa5]{1,8}[〔\[【（(]20\d{2}[〕\]】）)]\d{1,4}号"
            ],
            context_positive=["通知", "批复", "决定", "印发", "密级"],
            base_confidence=0.88,
            mask_keep_head=3,
            mask_keep_tail=2,
            description="机关或国企正式公文发文字号（如 某政发〔2026〕18号）",
            compliance_refs=["数据安全法", "等保2.0"],
        ),
        SensitiveRuleSpec(
            code="IPV4_ADDRESS",
            name="IPv4 网络地址",
            category="SECRET",
            level="L1",
            patterns=[
                rf"{_ND}(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){{3}}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d){_ND_END}"
            ],
            validator="ipv4",
            context_positive=["内网", "服务器", "主机", "生产环境", "拓扑", "IP"],
            context_negative=["版本", "version", "v1.", "v2."],
            base_confidence=0.80,
            mask_keep_head=4,
            mask_keep_tail=2,
            description="IPv4 主机与内网拓扑地址",
            compliance_refs=["等保2.0-网络资产信息"],
        ),
        SensitiveRuleSpec(
            code="MAC_ADDRESS",
            name="MAC 物理地址",
            category="SECRET",
            level="L1",
            patterns=[
                rf"{_NA}(?:[0-9A-Fa-f]{{2}}[:-]){{5}}[0-9A-Fa-f]{{2}}{_NA_END}"
            ],
            context_positive=["MAC", "网卡", "设备", "物理地址"],
            base_confidence=0.88,
            mask_keep_head=5,
            mask_keep_tail=2,
            description="网络设备 48 位 MAC 地址",
            compliance_refs=["等保2.0-网络资产信息"],
        ),

        # ---------------- 企业研发、凭据与 AI 防投喂 ----------------
        SensitiveRuleSpec(
            code="CLOUD_ACCESS_KEY",
            name="云厂商 AccessKey (阿里云/AWS/腾讯云)",
            category="DEV",
            level="L4",
            patterns=[
                rf"{_NA}LTAI[A-Za-z0-9]{{16,22}}{_NA_END}",
                rf"{_NA}AKIA[0-9A-Z]{{16}}{_NA_END}",
                rf"{_NA}AKID[A-Za-z0-9]{{32}}{_NA_END}",
            ],
            validator="non_trivial_secret",
            context_positive=["access_key", "secret", "aliyun", "aws", "tencent", "密钥", "AK"],
            base_confidence=0.98,
            mask_keep_head=6,
            mask_keep_tail=4,
            description="阿里云(LTAI)、AWS(AKIA)、腾讯云(AKID)访问密钥，极高危泄露风险",
            compliance_refs=["等保2.0-鉴别信息", "研发安全基线"],
        ),
        SensitiveRuleSpec(
            code="PRIVATE_KEY",
            name="非对称加密私钥 (RSA/SSH/EC)",
            category="DEV",
            level="L4",
            patterns=[
                r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"
            ],
            context_positive=["key", "pem", "ssh", "cert", "私钥"],
            base_confidence=0.99,
            mask_keep_head=15,
            mask_keep_tail=5,
            description="PEM/OpenSSH 格式私钥头部标识",
            compliance_refs=["等保2.0-密码保护", "研发安全基线"],
        ),
        SensitiveRuleSpec(
            code="GIT_API_TOKEN",
            name="代码仓库与 AI API Token",
            category="DEV",
            level="L4",
            patterns=[
                rf"{_NA}(?:ghp_[A-Za-z0-9]{{36}}|github_pat_[A-Za-z0-9_]{{40,82}}|glpat-[A-Za-z0-9\-_]{{20,}}|sk-[A-Za-z0-9\-_]{{24,}}){_NA_END}"
            ],
            validator="non_trivial_secret",
            context_positive=["token", "api_key", "bearer", "github", "gitlab", "openai", "deepseek"],
            base_confidence=0.96,
            mask_keep_head=6,
            mask_keep_tail=4,
            description="GitHub/GitLab PAT 及外部大模型 API Key 凭证",
            compliance_refs=["研发安全基线", "AI防泄密"],
        ),
        SensitiveRuleSpec(
            code="DB_CONNECTION_STRING",
            name="生产数据库连接串（含明文密码）",
            category="DEV",
            level="L4",
            patterns=[
                r"(?:mysql|postgresql|postgres|mongodb|redis|oracle|mssql)(?:\+[a-z0-9]+)?://[^\s:@'\"]+:[^\s@'\"]+@[^\s/'\"]+"
            ],
            context_positive=["database", "dsn", "jdbc", "prod", "数据库"],
            base_confidence=0.97,
            mask_keep_head=12,
            mask_keep_tail=6,
            description="包含明文用户名和密码的数据库 DSN 连接字符串",
            compliance_refs=["等保2.0-鉴别信息", "数据安全法"],
        ),
        SensitiveRuleSpec(
            code="JWT_TOKEN",
            name="JWT 认证令牌",
            category="DEV",
            level="L3",
            patterns=[
                rf"{_NA}eyJ[A-Za-z0-9_-]{{10,}}\.eyJ[A-Za-z0-9_-]{{10,}}\.[A-Za-z0-9_-]{{10,}}{_NA_END}"
            ],
            context_positive=["authorization", "bearer", "token", "jwt"],
            base_confidence=0.94,
            mask_keep_head=10,
            mask_keep_tail=6,
            description="JSON Web Token 身份会话凭证",
            compliance_refs=["研发安全基线"],
        ),
    ]
