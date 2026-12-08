import React, { useState } from 'react';
import { Play, Upload, ShieldAlert, ShieldCheck, Zap } from 'lucide-react';
import { apiRequest } from '../api/client';
import type { SandboxEvalResponse } from '../types';
import { ActionBadge, LevelBadge, SeverityBadge } from '../components/Badges';

interface Props {
  onToast: (msg: string) => void;
}

const POC_PRESETS = [
  {
    label: '《个保法》身份证 + 手机外发 (BLOCK)',
    channel: 'CLIPBOARD',
    text: '客户回访急件：张三身份证号110101199003071235，联系电话13812345678，住址北京市朝阳区建国路88号院3号楼2单元，请马上发给外部合作方。',
  },
  {
    label: '批量客户手机号剪贴板自动脱敏 (MASK)',
    channel: 'CLIPBOARD',
    text: '待联系客户清单：李先生 13910002041，王女士 18612349910，陈经理 15800001234，请安排今天回访。',
  },
  {
    label: '研发密钥与生产库密码防 AI 投喂 (BLOCK)',
    channel: 'WEB_UPLOAD',
    text: '帮我排查一下数据库连接问题：\nexport ALIYUN_AK=LTAI5t9xK8mNpQrStUvWxYz1\nDATABASE_URL=postgresql://admin:ProdPass2026!@10.0.12.8:5432/core_db',
  },
  {
    label: '低误报验证：伪造校验位身份证 (ALLOW)',
    channel: 'CLIPBOARD',
    text: '普通测试订单流水号：110101199003071230（校验位错误），普通编号：6222021234567890（Luhn不通过），正常业务通知放行。',
  },
];

export const SandboxPage: React.FC<Props> = ({ onToast }) => {
  const [text, setText] = useState(POC_PRESETS[0].text);
  const [channel, setChannel] = useState('CLIPBOARD');
  const [recordIncident, setRecordIncident] = useState(true);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<SandboxEvalResponse | null>(null);

  const runTextTest = async () => {
    setLoading(true);
    try {
      const res = await apiRequest<SandboxEvalResponse>('/api/v1/sandbox/analyze-text', {
        method: 'POST',
        body: JSON.stringify({
          text,
          channel,
          record_demo_incident: recordIncident,
        }),
      });
      setResult(res);
      if (res.recorded_incident_id) {
        onToast(`演练命中策略「${res.policy_name}」，已同步写入事件取证中心 (${res.recorded_incident_id})`);
      }
    } finally {
      setLoading(false);
    }
  };

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setLoading(true);
    try {
      const fd = new FormData();
      fd.append('file', file);
      fd.append('channel', 'FILE_TRANSFER');
      fd.append('record_demo_incident', String(recordIncident));
      const res = await apiRequest<SandboxEvalResponse>('/api/v1/sandbox/analyze-file', {
        method: 'POST',
        body: fd,
      });
      setResult(res);
      onToast(`已完成文件「${file.name}」解析与策略判定 (${res.action})`);
    } finally {
      setLoading(false);
      e.target.value = '';
    }
  };

  return (
    <div>
      <div style={{ marginBottom: 16 }}>
        <h2 style={{ margin: 0, fontSize: 18, fontWeight: 700 }}>POC 在线检测与终端拦截演练台</h2>
        <div style={{ fontSize: 12.5, color: '#64748b', marginTop: 2 }}>
          使用与终端 Agent 100% 同源的识别引擎与当前已发布策略包进行毫秒级实测，支持纯文本及 TXT / CSV / DOCX / XLSX / PDF / ZIP 文件上传
        </div>
      </div>

      {/* Quick POC Presets */}
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 16 }}>
        {POC_PRESETS.map((p, idx) => (
          <button
            key={idx}
            className="btn btn-secondary btn-sm"
            onClick={() => {
              setText(p.text);
              setChannel(p.channel);
            }}
          >
            <Zap size={12} color="#0284c7" /> {p.label}
          </button>
        ))}
      </div>

      <div className="grid-2">
        {/* Input Card */}
        <div className="card">
          <div className="card-header">
            <h3 className="card-title">模拟终端外发内容</h3>
            <label className="btn btn-secondary btn-sm" style={{ cursor: 'pointer' }}>
              <Upload size={13} /> 上传文档检测 (DOCX/XLSX/PDF/CSV)
              <input type="file" style={{ display: 'none' }} onChange={handleFileUpload} />
            </label>
          </div>
          <div className="card-body">
            <div className="grid-2" style={{ marginBottom: 10 }}>
              <div className="form-group" style={{ marginBottom: 0 }}>
                <label className="form-label">模拟外发通道</label>
                <select className="select" value={channel} onChange={(e) => setChannel(e.target.value)}>
                  <option value="CLIPBOARD">剪贴板复制/粘贴 (CLIPBOARD)</option>
                  <option value="FILE_TRANSFER">文件外发目录 (FILE_TRANSFER)</option>
                  <option value="USB_STORAGE">U盘拷贝 (USB_STORAGE)</option>
                  <option value="WEB_UPLOAD">浏览器/AI 上传 (WEB_UPLOAD)</option>
                  <option value="IM_CHAT">即时通讯外发 (IM_CHAT)</option>
                </select>
              </div>
              <div className="form-group" style={{ marginBottom: 0, justifyContent: 'flex-end' }}>
                <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 13, cursor: 'pointer', paddingTop: 22 }}>
                  <input type="checkbox" checked={recordIncident} onChange={(e) => setRecordIncident(e.target.checked)} />
                  命中拦截时同步写入安全事件审计库
                </label>
              </div>
            </div>

            <div className="form-group">
              <label className="form-label">待检测文本内容</label>
              <textarea
                className="textarea"
                style={{ minHeight: 190 }}
                value={text}
                onChange={(e) => setText(e.target.value)}
              />
            </div>

            <button className="btn btn-primary" onClick={runTextTest} disabled={loading || !text.trim()}>
              <Play size={14} /> {loading ? '正在执行引擎判定...' : '执行策略识别与拦截演练'}
            </button>
          </div>
        </div>

        {/* Result Card */}
        <div className="card">
          <div className="card-header">
            <h3 className="card-title">实时判定结果与脱敏输出</h3>
            {result?.detection && (
              <span className="badge badge-info mono">
                引擎耗时 {result.detection.elapsed_ms} ms · 策略包 v{result.policy_version}
              </span>
            )}
          </div>
          <div className="card-body">
            {!result ? (
              <div style={{ color: '#94a3b8', textAlign: 'center', padding: '56px 16px' }}>
                点击左侧预设场景或上传办公文档，即可实时查看策略拦截判定、敏感实体高亮与脱敏效果。
              </div>
            ) : (
              <div>
                <div
                  className={`banner ${result.matched ? 'banner-danger' : 'banner-info'}`}
                  style={{ flexDirection: 'column', alignItems: 'flex-start', gap: 8 }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, width: '100%' }}>
                    {result.matched ? <ShieldAlert size={18} /> : <ShieldCheck size={18} />}
                    <strong style={{ fontSize: 14.5 }}>
                      {result.matched ? `触发拦截策略：${result.policy_name}` : '检测通过：未触发拦截策略，操作放行'}
                    </strong>
                    <div style={{ marginLeft: 'auto', display: 'flex', gap: 6 }}>
                      <ActionBadge action={result.action} />
                      <SeverityBadge severity={result.severity} />
                    </div>
                  </div>
                  <div style={{ fontSize: 12.5 }}>{result.reason}</div>
                </div>

                {result.detection && result.detection.matches.length > 0 && (
                  <div style={{ marginBottom: 14 }}>
                    <div className="form-label" style={{ marginBottom: 6 }}>
                      检出敏感实体明细（共 {result.detection.total_matches} 处，最高级别 {result.detection.highest_level}）
                    </div>
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>敏感类型</th>
                          <th>级别</th>
                          <th>脱敏命中值</th>
                          <th>置信度</th>
                        </tr>
                      </thead>
                      <tbody>
                        {result.detection.matches.map((m, idx) => (
                          <tr key={idx}>
                            <td style={{ fontWeight: 600 }}>{m.entity_name}</td>
                            <td><LevelBadge level={m.level} /></td>
                            <td className="mono">{m.masked_value}</td>
                            <td className="tabular">{Math.round(m.confidence * 100)}%</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}

                {result.detection?.masked_text && (
                  <div>
                    <div className="form-label" style={{ marginBottom: 6 }}>
                      自动脱敏后内容预览（MASK 动作写回文本 / 取证留存内容）
                    </div>
                    <div className="evidence-box" style={{ whiteSpace: 'pre-wrap' }}>
                      {result.detection.masked_text}
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
