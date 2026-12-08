import React, { useEffect, useState } from 'react';
import { Sparkles, Plus, Trash2, X, CheckCircle2, AlertTriangle } from 'lucide-react';
import { apiRequest } from '../api/client';
import type { SensitiveRule } from '../types';
import { LevelBadge } from '../components/Badges';

interface Props {
  onToast: (msg: string) => void;
}

export const RulesPage: React.FC<Props> = ({ onToast }) => {
  const [rules, setRules] = useState<SensitiveRule[]>([]);
  const [category, setCategory] = useState('ALL');
  const [search, setSearch] = useState('');

  // Smart Regex Assistant modal
  const [showRegexModal, setShowRegexModal] = useState(false);
  const [posInput, setPosInput] = useState('HT-2026-0001\nHT-2026-0142\nHT-2026-8899');
  const [negInput, setNegInput] = useState('ORD-2026-0001\nHT-26-01\n普通工单1234');
  const [genResult, setGenResult] = useState<{
    pattern: string;
    redos_safe: boolean;
    safety_message: string;
    precision: number;
    recall: number;
    f1: number;
  } | null>(null);

  // Create Rule form
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [code, setCode] = useState('');
  const [name, setName] = useState('');
  const [ruleCategory, setRuleCategory] = useState('CUSTOM');
  const [level, setLevel] = useState('L3');
  const [patternText, setPatternText] = useState('');
  const [keywordsText, setKeywordsText] = useState('');
  const [ctxPosText, setCtxPosText] = useState('');
  const [description, setDescription] = useState('');

  const load = async () => {
    const params = new URLSearchParams();
    if (category !== 'ALL') params.set('category', category);
    if (search.trim()) params.set('search', search.trim());
    const res = await apiRequest<SensitiveRule[]>(`/api/v1/rules?${params.toString()}`);
    setRules(res);
  };

  useEffect(() => {
    load();
  }, [category]);

  const toggleRule = async (r: SensitiveRule) => {
    await apiRequest(`/api/v1/rules/${r.id}`, {
      method: 'PUT',
      body: JSON.stringify({ enabled: !r.enabled }),
    });
    onToast(`已${r.enabled ? '停用' : '启用'}规则「${r.name}」`);
    await load();
  };

  const deleteRule = async (r: SensitiveRule) => {
    if (!window.confirm(`确认删除自定义规则「${r.name}」？`)) return;
    await apiRequest(`/api/v1/rules/${r.id}`, { method: 'DELETE' });
    onToast(`已删除规则 ${r.code}`);
    await load();
  };

  const runRegexAssistant = async () => {
    const positives = posInput.split('\n').map((s) => s.trim()).filter(Boolean);
    const negatives = negInput.split('\n').map((s) => s.trim()).filter(Boolean);
    const res = await apiRequest<NonNullable<typeof genResult>>('/api/v1/rules/regex-generate', {
      method: 'POST',
      body: JSON.stringify({ positives, negatives }),
    });
    setGenResult(res);
  };

  const promoteGeneratedToRule = () => {
    if (!genResult) return;
    setCode('CUSTOM_CONTRACT_ID');
    setName('企业核心合同编号');
    setRuleCategory('SECRET');
    setLevel('L4');
    setPatternText(genResult.pattern);
    setKeywordsText('');
    setCtxPosText('合同, 编号, 签署');
    setDescription('由智能正则助手基于业务样本自动学习生成');
    setShowRegexModal(false);
    setShowCreateModal(true);
  };

  const createRule = async (e: React.FormEvent) => {
    e.preventDefault();
    await apiRequest('/api/v1/rules', {
      method: 'POST',
      body: JSON.stringify({
        code,
        name,
        category: ruleCategory,
        level,
        patterns: patternText.split('\n').map((s) => s.trim()).filter(Boolean),
        keywords: keywordsText.split(/[,，\n]/).map((s) => s.trim()).filter(Boolean),
        context_positive: ctxPosText.split(/[,，\n]/).map((s) => s.trim()).filter(Boolean),
        description,
      }),
    });
    onToast(`自定义规则 ${code} 已入库，可用于策略编排并下发至终端`);
    setShowCreateModal(false);
    await load();
  };

  return (
    <div>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 16 }}>
        <div>
          <h2 style={{ margin: 0, fontSize: 18, fontWeight: 700 }}>敏感数据分类分级规则库</h2>
          <div style={{ fontSize: 12.5, color: '#64748b', marginTop: 2 }}>
            内置 26+ 中国本土高精度校验规则（支持中文混排边界、数学校验位与上下文防误报），并集成 openDLP 正则智能生成助手
          </div>
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          <button className="btn btn-secondary" onClick={() => setShowRegexModal(true)}>
            <Sparkles size={14} color="#0284c7" /> 智能正则生成助手
          </button>
          <button
            className="btn btn-primary"
            onClick={() => {
              setCode('');
              setName('');
              setPatternText('');
              setKeywordsText('');
              setCtxPosText('');
              setDescription('');
              setShowCreateModal(true);
            }}
          >
            <Plus size={14} /> 新建自定义规则
          </button>
        </div>
      </div>

      <div className="card" style={{ padding: 14, marginBottom: 16, display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
        {[
          { key: 'ALL', label: '全部分类' },
          { key: 'PIPL', label: '个保法 PIPL' },
          { key: 'FINANCE', label: '金融 JR/T 0197' },
          { key: 'SECRET', label: '政企标密/数安法' },
          { key: 'DEV', label: '研发密钥/AI防泄密' },
          { key: 'CUSTOM', label: '企业自定义' },
        ].map((c) => (
          <button
            key={c.key}
            className={`btn btn-sm ${category === c.key ? 'btn-primary' : 'btn-secondary'}`}
            onClick={() => setCategory(c.key)}
          >
            {c.label}
          </button>
        ))}
        <input
          className="input"
          style={{ maxWidth: 240, marginLeft: 'auto' }}
          placeholder="搜索编码或规则名称..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && load()}
        />
      </div>

      <div className="card">
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>编码 / 名称</th>
                <th>合规域</th>
                <th>数据分级</th>
                <th>校验机制</th>
                <th>合规依据</th>
                <th>状态</th>
                <th style={{ textAlign: 'right' }}>操作</th>
              </tr>
            </thead>
            <tbody>
              {rules.map((r) => (
                <tr key={r.id}>
                  <td>
                    <div style={{ fontWeight: 600 }}>{r.name}</div>
                    <div className="mono" style={{ fontSize: 11.5, color: '#64748b' }}>
                      {r.code} {r.is_builtin ? '· 内置' : '· 自定义'}
                    </div>
                  </td>
                  <td><span className="badge badge-neutral">{r.category}</span></td>
                  <td><LevelBadge level={r.level} /></td>
                  <td style={{ fontSize: 12 }}>
                    {r.validator ? (
                      <span className="badge badge-success">算法校验: {r.validator}</span>
                    ) : r.keywords.length > 0 ? (
                      <span className="badge badge-info">关键词词典 ({r.keywords.length})</span>
                    ) : (
                      <span className="badge badge-neutral">正则匹配 ({r.patterns.length})</span>
                    )}
                  </td>
                  <td style={{ maxWidth: 230, fontSize: 12, color: '#475569' }}>
                    {r.compliance_refs?.join(' · ') || r.description?.slice(0, 36)}
                  </td>
                  <td>
                    <button
                      className={`badge ${r.enabled ? 'badge-success' : 'badge-neutral'}`}
                      style={{ border: 'none', cursor: 'pointer' }}
                      onClick={() => toggleRule(r)}
                    >
                      {r.enabled ? '启用' : '停用'}
                    </button>
                  </td>
                  <td style={{ textAlign: 'right' }}>
                    {!r.is_builtin && (
                      <button className="btn btn-ghost btn-sm" onClick={() => deleteRule(r)}>
                        <Trash2 size={14} color="#dc2626" />
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Smart Regex Assistant Modal */}
      {showRegexModal && (
        <div className="modal-backdrop">
          <div className="modal-panel" style={{ maxWidth: 700 }}>
            <div className="modal-header">
              <h3 className="card-title">智能正则生成助手（基于样本学习 + ReDoS 安全体检）</h3>
              <button className="btn btn-ghost btn-sm" onClick={() => setShowRegexModal(false)}><X size={16} /></button>
            </div>
            <div className="modal-body">
              <div className="grid-2">
                <div className="form-group">
                  <label className="form-label">正样本（需要命中的业务编号，每行 1 条）</label>
                  <textarea className="textarea mono" value={posInput} onChange={(e) => setPosInput(e.target.value)} />
                </div>
                <div className="form-group">
                  <label className="form-label">负样本（易混淆但不应命中，每行 1 条）</label>
                  <textarea className="textarea mono" value={negInput} onChange={(e) => setNegInput(e.target.value)} />
                </div>
              </div>
              <button className="btn btn-primary" onClick={runRegexAssistant}>
                <Sparkles size={14} /> 自动生成并回测验证
              </button>

              {genResult && (
                <div className="card" style={{ marginTop: 16, padding: 14, background: '#f8fafc' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
                    <span style={{ fontWeight: 600 }}>生成的正则表达式</span>
                    <span className={`badge ${genResult.redos_safe ? 'badge-success' : 'badge-danger'}`}>
                      {genResult.redos_safe ? <CheckCircle2 size={12} /> : <AlertTriangle size={12} />}
                      {genResult.safety_message}
                    </span>
                  </div>
                  <div className="evidence-box" style={{ background: '#fff', fontSize: 13 }}>{genResult.pattern}</div>
                  <div style={{ display: 'flex', gap: 18, marginTop: 12, fontSize: 13 }}>
                    <span>精确率 Precision: <strong>{(genResult.precision * 100).toFixed(1)}%</strong></span>
                    <span>召回率 Recall: <strong>{(genResult.recall * 100).toFixed(1)}%</strong></span>
                    <span>F1 Score: <strong>{(genResult.f1 * 100).toFixed(1)}%</strong></span>
                  </div>
                  <div style={{ marginTop: 14 }}>
                    <button className="btn btn-primary btn-sm" onClick={promoteGeneratedToRule}>
                      一键转为自定义敏感规则 →
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Create Custom Rule Modal */}
      {showCreateModal && (
        <div className="modal-backdrop">
          <div className="modal-panel">
            <div className="modal-header">
              <h3 className="card-title">新建自定义敏感数据类型</h3>
              <button className="btn btn-ghost btn-sm" onClick={() => setShowCreateModal(false)}><X size={16} /></button>
            </div>
            <form onSubmit={createRule}>
              <div className="modal-body">
                <div className="grid-2">
                  <div className="form-group">
                    <label className="form-label">规则编码 (英文大写)</label>
                    <input className="input mono" value={code} onChange={(e) => setCode(e.target.value)} required placeholder="CONTRACT_NO" />
                  </div>
                  <div className="form-group">
                    <label className="form-label">规则名称</label>
                    <input className="input" value={name} onChange={(e) => setName(e.target.value)} required placeholder="企业核心合同号" />
                  </div>
                </div>
                <div className="grid-2">
                  <div className="form-group">
                    <label className="form-label">所属合规分类</label>
                    <select className="select" value={ruleCategory} onChange={(e) => setRuleCategory(e.target.value)}>
                      <option value="CUSTOM">企业自定义</option>
                      <option value="PIPL">个保法 PIPL</option>
                      <option value="FINANCE">金融 JR/T 0197</option>
                      <option value="SECRET">政企标密/数安法</option>
                      <option value="DEV">研发与 AI 安全</option>
                    </select>
                  </div>
                  <div className="form-group">
                    <label className="form-label">敏感分级</label>
                    <select className="select" value={level} onChange={(e) => setLevel(e.target.value)}>
                      <option value="L4">L4 核心/极敏</option>
                      <option value="L3">L3 重要/高敏</option>
                      <option value="L2">L2 一般敏感</option>
                      <option value="L1">L1 内部低敏</option>
                    </select>
                  </div>
                </div>
                <div className="form-group">
                  <label className="form-label">正则表达式（每行 1 条，自动执行 ReDoS 体检）</label>
                  <textarea className="textarea mono" value={patternText} onChange={(e) => setPatternText(e.target.value)} placeholder="HT-2026-\d{4}" />
                </div>
                <div className="form-group">
                  <label className="form-label">敏感关键词字典（逗号分隔，可选）</label>
                  <input className="input" value={keywordsText} onChange={(e) => setKeywordsText(e.target.value)} placeholder="核心报价, 内部战略计划" />
                </div>
                <div className="form-group">
                  <label className="form-label">上下文增强关键词（命中附近词汇提升置信度）</label>
                  <input className="input" value={ctxPosText} onChange={(e) => setCtxPosText(e.target.value)} placeholder="合同, 编号, 机密" />
                </div>
                <div className="form-group">
                  <label className="form-label">说明</label>
                  <input className="input" value={description} onChange={(e) => setDescription(e.target.value)} />
                </div>
              </div>
              <div className="modal-footer">
                <button type="button" className="btn btn-secondary" onClick={() => setShowCreateModal(false)}>取消</button>
                <button type="submit" className="btn btn-primary">保存规则</button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
