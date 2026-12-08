import React, { useEffect, useState } from 'react';
import {
  Plus,
  Send,
  History,
  RotateCcw,
  Trash2,
  Edit3,
  BookOpen,
  X,
} from 'lucide-react';
import { apiRequest } from '../api/client';
import type { AgentGroup, Policy, PolicyRelease, SensitiveRule } from '../types';
import { ActionBadge, ChannelTag } from '../components/Badges';

interface Props {
  onToast: (msg: string) => void;
}

const ALL_CHANNELS = [
  { code: 'CLIPBOARD', label: '剪贴板' },
  { code: 'FILE_TRANSFER', label: '文件外发目录' },
  { code: 'USB_STORAGE', label: 'U盘/移动存储' },
  { code: 'WEB_UPLOAD', label: '浏览器上传' },
  { code: 'IM_CHAT', label: '即时通讯 IM' },
];

export const PoliciesPage: React.FC<Props> = ({ onToast }) => {
  const [policies, setPolicies] = useState<Policy[]>([]);
  const [latestVersion, setLatestVersion] = useState(0);
  const [hasUnpublished, setHasUnpublished] = useState(false);
  const [rules, setRules] = useState<SensitiveRule[]>([]);
  const [groups, setGroups] = useState<AgentGroup[]>([]);
  const [releases, setReleases] = useState<PolicyRelease[]>([]);
  const [templates, setTemplates] = useState<Array<{ key: string; name: string; description: string }>>([]);

  const [showEditor, setShowEditor] = useState(false);
  const [editingId, setEditingId] = useState<number | null>(null);
  const [showReleases, setShowReleases] = useState(false);
  const [showTemplates, setShowTemplates] = useState(false);
  const [publishing, setPublishing] = useState(false);
  const [changelog, setChangelog] = useState('');

  // Form state
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [complianceTemplate, setComplianceTemplate] = useState('PIPL');
  const [priority, setPriority] = useState(20);
  const [scopeType, setScopeType] = useState<'ALL' | 'GROUP'>('ALL');
  const [scopeGroupId, setScopeGroupId] = useState<string>('');
  const [channels, setChannels] = useState<string[]>(['CLIPBOARD', 'FILE_TRANSFER', 'USB_STORAGE']);
  const [conditionLogic, setConditionLogic] = useState<'OR' | 'AND'>('OR');
  const [conditions, setConditions] = useState<Array<{ entity_code: string; min_count: number; min_confidence: number }>>([
    { entity_code: 'ID_CARD', min_count: 1, min_confidence: 0.8 },
  ]);
  const [action, setAction] = useState<'BLOCK' | 'QUARANTINE' | 'MASK' | 'WARN' | 'AUDIT'>('BLOCK');
  const [ignoreKeywords, setIgnoreKeywords] = useState('');

  const loadAll = async () => {
    const [pRes, rRes, gRes, relRes, tplRes] = await Promise.all([
      apiRequest<{ latest_version: number; has_unpublished_changes: boolean; items: Policy[] }>('/api/v1/policies'),
      apiRequest<SensitiveRule[]>('/api/v1/rules'),
      apiRequest<AgentGroup[]>('/api/v1/agents/groups'),
      apiRequest<PolicyRelease[]>('/api/v1/policies/releases'),
      apiRequest<Array<{ key: string; name: string; description: string }>>('/api/v1/rules/compliance-templates'),
    ]);
    setPolicies(pRes.items);
    setLatestVersion(pRes.latest_version);
    setHasUnpublished(pRes.has_unpublished_changes);
    setRules(rRes);
    setGroups(gRes);
    setReleases(relRes);
    setTemplates(tplRes);
  };

  useEffect(() => {
    loadAll();
  }, []);

  const openCreate = () => {
    setEditingId(null);
    setName('');
    setDescription('');
    setComplianceTemplate('PIPL');
    setPriority(20);
    setScopeType('ALL');
    setScopeGroupId('');
    setChannels(['CLIPBOARD', 'FILE_TRANSFER', 'USB_STORAGE']);
    setConditionLogic('OR');
    setConditions([{ entity_code: rules[0]?.code || 'ID_CARD', min_count: 1, min_confidence: 0.8 }]);
    setAction('BLOCK');
    setIgnoreKeywords('');
    setShowEditor(true);
  };

  const openEdit = (p: Policy) => {
    setEditingId(p.id);
    setName(p.name);
    setDescription(p.description);
    setComplianceTemplate(p.compliance_template);
    setPriority(p.priority);
    setScopeType(p.scope_type === 'GROUP' ? 'GROUP' : 'ALL');
    setScopeGroupId(p.scope_targets?.[0] ? String(p.scope_targets[0]) : '');
    setChannels(p.channels);
    setConditionLogic(p.condition_logic);
    setConditions(p.conditions.length ? p.conditions : [{ entity_code: 'ID_CARD', min_count: 1, min_confidence: 0.8 }]);
    setAction(p.action);
    const kws = (p.exceptions?.ignore_keywords as string[] | undefined) || [];
    setIgnoreKeywords(kws.join(', '));
    setShowEditor(true);
  };

  const savePolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    const payload = {
      name,
      description,
      compliance_template: complianceTemplate,
      priority: Number(priority),
      enabled: true,
      scope_type: scopeType,
      scope_targets: scopeType === 'GROUP' && scopeGroupId ? [Number(scopeGroupId)] : [],
      channels,
      condition_logic: conditionLogic,
      conditions,
      action,
      exceptions: {
        ignore_keywords: ignoreKeywords.split(/[,，\n]/).map((s) => s.trim()).filter(Boolean),
      },
    };
    if (editingId) {
      await apiRequest(`/api/v1/policies/${editingId}`, { method: 'PUT', body: JSON.stringify(payload) });
      onToast('策略已更新，请点击“发布并下发终端”使新版本生效');
    } else {
      await apiRequest('/api/v1/policies', { method: 'POST', body: JSON.stringify(payload) });
      onToast('新策略已创建，请点击“发布并下发终端”推送至终端');
    }
    setShowEditor(false);
    await loadAll();
  };

  const toggleEnabled = async (p: Policy) => {
    await apiRequest(`/api/v1/policies/${p.id}`, {
      method: 'PUT',
      body: JSON.stringify({ enabled: !p.enabled }),
    });
    onToast(`已${p.enabled ? '停用' : '启用'}策略「${p.name}」，请发布生效`);
    await loadAll();
  };

  const removePolicy = async (p: Policy) => {
    if (!window.confirm(`确认删除策略「${p.name}」吗？`)) return;
    await apiRequest(`/api/v1/policies/${p.id}`, { method: 'DELETE' });
    onToast('策略已删除，请发布以同步至终端');
    await loadAll();
  };

  const publishNow = async () => {
    setPublishing(true);
    try {
      const res = await apiRequest<{ release: PolicyRelease; pushed_online_agents: number }>('/api/v1/policies/publish', {
        method: 'POST',
        body: JSON.stringify({ changelog: changelog.trim() || `策略中心发布版本 v${latestVersion + 1}` }),
      });
      setChangelog('');
      onToast(`已签名发布策略包 v${res.release.version}，已实时推送至 ${res.pushed_online_agents} 台在线终端`);
      await loadAll();
    } finally {
      setPublishing(false);
    }
  };

  const handleRollback = async (ver: number) => {
    if (!window.confirm(`确认回滚并下发历史策略快照 v${ver} 吗？`)) return;
    const res = await apiRequest<{ release: PolicyRelease; pushed_online_agents: number }>(
      `/api/v1/policies/releases/${ver}/rollback`,
      { method: 'POST' },
    );
    onToast(`已回滚至 v${ver} 并签发新版本 v${res.release.version}（推送 ${res.pushed_online_agents} 台在线终端）`);
    setShowReleases(false);
    await loadAll();
  };

  const applyTemplate = async (key: string) => {
    const res = await apiRequest<{ applied_count: number }>(`/api/v1/policies/apply-template/${key}`, {
      method: 'POST',
    });
    onToast(`已导入合规模板 ${key}（共 ${res.applied_count} 条策略），请发布下发`);
    setShowTemplates(false);
    await loadAll();
  };

  const toggleChannel = (code: string) => {
    setChannels((prev) => (prev.includes(code) ? prev.filter((c) => c !== code) : [...prev, code]));
  };

  return (
    <div>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 16, flexWrap: 'wrap', gap: 12 }}>
        <div>
          <h2 style={{ margin: 0, fontSize: 18, fontWeight: 700 }}>策略编排与下发中心</h2>
          <div style={{ fontSize: 12.5, color: '#64748b', marginTop: 2 }}>
            当前线上签名策略包：<strong className="mono" style={{ color: '#0284c7' }}>v{latestVersion}</strong>（HMAC-SHA256 防篡改签名，终端秒级热更新）
          </div>
        </div>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          <button className="btn btn-secondary" onClick={() => setShowTemplates(true)}>
            <BookOpen size={14} /> 国内合规模板
          </button>
          <button className="btn btn-secondary" onClick={() => setShowReleases(true)}>
            <History size={14} /> 发布历史 / 回滚
          </button>
          <button className="btn btn-secondary" onClick={openCreate}>
            <Plus size={14} /> 新建策略
          </button>
          <button id="btn-publish-policy" className="btn btn-primary" onClick={publishNow} disabled={publishing}>
            <Send size={14} /> {publishing ? '编译下发中...' : '发布并下发终端'}
          </button>
        </div>
      </div>

      {hasUnpublished && (
        <div className="banner banner-warning">
          <span>检测到策略存在未发布的本地修改，点击右侧「发布并下发终端」即可生成新版本签名策略包并实时推送到在线终端。</span>
          <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
            <input
              className="input"
              style={{ width: 220, padding: '5px 9px', fontSize: 12.5 }}
              placeholder="本次发布变更说明（可选）"
              value={changelog}
              onChange={(e) => setChangelog(e.target.value)}
            />
            <button className="btn btn-primary btn-sm" onClick={publishNow} disabled={publishing}>
              立即发布 v{latestVersion + 1}
            </button>
          </div>
        </div>
      )}

      <div className="card">
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>优先级</th>
                <th>策略名称与合规归属</th>
                <th>生效范围</th>
                <th>受控通道</th>
                <th>检测条件</th>
                <th>处置动作</th>
                <th>状态</th>
                <th style={{ textAlign: 'right' }}>操作</th>
              </tr>
            </thead>
            <tbody>
              {policies.map((p) => (
                <tr key={p.id}>
                  <td className="mono tabular" style={{ fontWeight: 600 }}>P{p.priority}</td>
                  <td style={{ maxWidth: 280 }}>
                    <div style={{ fontWeight: 600, color: '#0f172a' }}>{p.name}</div>
                    <div style={{ fontSize: 11.5, color: '#64748b', marginTop: 2 }}>
                      模板: {p.compliance_template} {p.description ? `· ${p.description.slice(0, 44)}...` : ''}
                    </div>
                  </td>
                  <td>
                    <span className="badge badge-neutral">
                      {p.scope_type === 'ALL'
                        ? '全员终端'
                        : p.scope_type === 'GROUP'
                        ? `分组 #${p.scope_targets.join(',')}`
                        : `单机 ${p.scope_targets.join(',')}`}
                    </span>
                  </td>
                  <td>
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4, maxWidth: 210 }}>
                      {p.channels.map((ch) => <ChannelTag key={ch} channel={ch} />)}
                    </div>
                  </td>
                  <td style={{ fontSize: 12.5 }}>
                    <span className="badge badge-info" style={{ marginRight: 5 }}>{p.condition_logic}</span>
                    {p.conditions.map((c, idx) => (
                      <span key={idx} className="mono" style={{ marginRight: 6 }}>
                        {c.entity_code}≥{c.min_count}
                      </span>
                    ))}
                  </td>
                  <td><ActionBadge action={p.action} /></td>
                  <td>
                    <button
                      className={`badge ${p.enabled ? 'badge-success' : 'badge-neutral'}`}
                      style={{ border: 'none', cursor: 'pointer' }}
                      onClick={() => toggleEnabled(p)}
                    >
                      {p.enabled ? '已启用' : '已停用'}
                    </button>
                  </td>
                  <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                    <button className="btn btn-ghost btn-sm" onClick={() => openEdit(p)} title="编辑">
                      <Edit3 size={14} />
                    </button>
                    <button className="btn btn-ghost btn-sm" onClick={() => removePolicy(p)} title="删除">
                      <Trash2 size={14} color="#dc2626" />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Create / Edit Modal */}
      {showEditor && (
        <div className="modal-backdrop">
          <div className="modal-panel">
            <div className="modal-header">
              <h3 className="card-title">{editingId ? '编辑终端拦截策略' : '新建终端拦截策略'}</h3>
              <button className="btn btn-ghost btn-sm" onClick={() => setShowEditor(false)}><X size={16} /></button>
            </div>
            <form onSubmit={savePolicy}>
              <div className="modal-body">
                <div className="grid-2">
                  <div className="form-group">
                    <label className="form-label">策略名称</label>
                    <input className="input" value={name} onChange={(e) => setName(e.target.value)} required placeholder="例如：禁止研发终端剪贴板外发生产密钥" />
                  </div>
                  <div className="form-group">
                    <label className="form-label">合规框架归属</label>
                    <select className="select" value={complianceTemplate} onChange={(e) => setComplianceTemplate(e.target.value)}>
                      <option value="PIPL">《个保法 PIPL》</option>
                      <option value="FINANCE">金融 JR/T 0197</option>
                      <option value="SECRET">《数安法》/ 等保 2.0</option>
                      <option value="DEV">企业研发与 AI 安全</option>
                      <option value="CUSTOM">企业自定义</option>
                    </select>
                  </div>
                </div>

                <div className="grid-3">
                  <div className="form-group">
                    <label className="form-label">执行动作</label>
                    <select className="select" value={action} onChange={(e) => setAction(e.target.value as typeof action)}>
                      <option value="BLOCK">BLOCK 强阻断</option>
                      <option value="QUARANTINE">QUARANTINE 隔离外发文件</option>
                      <option value="MASK">MASK 自动脱敏替换</option>
                      <option value="WARN">WARN 弹窗警示放行</option>
                      <option value="AUDIT">AUDIT 仅记录审计</option>
                    </select>
                  </div>
                  <div className="form-group">
                    <label className="form-label">生效范围</label>
                    <select className="select" value={scopeType} onChange={(e) => setScopeType(e.target.value as 'ALL' | 'GROUP')}>
                      <option value="ALL">全员终端</option>
                      <option value="GROUP">按部门分组灰度</option>
                    </select>
                  </div>
                  <div className="form-group">
                    <label className="form-label">优先级（越小越优先）</label>
                    <input type="number" className="input" value={priority} onChange={(e) => setPriority(Number(e.target.value))} min={1} max={999} />
                  </div>
                </div>

                {scopeType === 'GROUP' && (
                  <div className="form-group">
                    <label className="form-label">选择目标终端分组</label>
                    <select className="select" value={scopeGroupId} onChange={(e) => setScopeGroupId(e.target.value)} required>
                      <option value="">请选择部门分组...</option>
                      {groups.map((g) => (
                        <option key={g.id} value={g.id}>{g.name} ({g.department})</option>
                      ))}
                    </select>
                  </div>
                )}

                <div className="form-group">
                  <label className="form-label">受控外发通道</label>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                    {ALL_CHANNELS.map((ch) => (
                      <label key={ch.code} style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 13, cursor: 'pointer', background: '#f8fafc', padding: '5px 10px', borderRadius: 6, border: '1px solid #e2e8f0' }}>
                        <input type="checkbox" checked={channels.includes(ch.code)} onChange={() => toggleChannel(ch.code)} />
                        {ch.label}
                      </label>
                    ))}
                  </div>
                </div>

                <div className="form-group">
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <label className="form-label">敏感类型命中条件（逻辑关系）</label>
                    <select className="select" style={{ width: 140, padding: '4px 8px', fontSize: 12 }} value={conditionLogic} onChange={(e) => setConditionLogic(e.target.value as 'OR' | 'AND')}>
                      <option value="OR">满足任一条件 (OR)</option>
                      <option value="AND">同时满足全部 (AND)</option>
                    </select>
                  </div>
                  {conditions.map((cond, idx) => (
                    <div key={idx} style={{ display: 'flex', gap: 8, marginTop: 6 }}>
                      <select
                        className="select"
                        style={{ flex: 2 }}
                        value={cond.entity_code}
                        onChange={(e) => {
                          const next = [...conditions];
                          next[idx] = { ...next[idx], entity_code: e.target.value };
                          setConditions(next);
                        }}
                      >
                        {rules.map((r) => (
                          <option key={r.code} value={r.code}>[{r.level}] {r.name} ({r.code})</option>
                        ))}
                      </select>
                      <input
                        type="number"
                        className="input"
                        style={{ width: 95 }}
                        min={1}
                        value={cond.min_count}
                        onChange={(e) => {
                          const next = [...conditions];
                          next[idx] = { ...next[idx], min_count: Number(e.target.value) };
                          setConditions(next);
                        }}
                        title="最小命中条数"
                      />
                      <button
                        type="button"
                        className="btn btn-ghost btn-sm"
                        disabled={conditions.length <= 1}
                        onClick={() => setConditions(conditions.filter((_, i) => i !== idx))}
                      >
                        <X size={14} />
                      </button>
                    </div>
                  ))}
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    style={{ marginTop: 8, alignSelf: 'flex-start' }}
                    onClick={() => setConditions([...conditions, { entity_code: 'MOBILE_PHONE', min_count: 1, min_confidence: 0.8 }])}
                  >
                    + 添加敏感类型条件
                  </button>
                </div>

                <div className="form-group">
                  <label className="form-label">例外白名单关键词（逗号分隔，命中则放行）</label>
                  <input className="input" value={ignoreKeywords} onChange={(e) => setIgnoreKeywords(e.target.value)} placeholder="例如：【公开脱敏样例】, 测试专用数据" />
                </div>

                <div className="form-group">
                  <label className="form-label">策略说明</label>
                  <textarea className="textarea" style={{ minHeight: 62 }} value={description} onChange={(e) => setDescription(e.target.value)} />
                </div>
              </div>
              <div className="modal-footer">
                <button type="button" className="btn btn-secondary" onClick={() => setShowEditor(false)}>取消</button>
                <button type="submit" className="btn btn-primary">保存策略</button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Releases / Rollback Modal */}
      {showReleases && (
        <div className="modal-backdrop">
          <div className="modal-panel" style={{ maxWidth: 760 }}>
            <div className="modal-header">
              <h3 className="card-title">签名策略包发布历史与一键回滚</h3>
              <button className="btn btn-ghost btn-sm" onClick={() => setShowReleases(false)}><X size={16} /></button>
            </div>
            <div className="modal-body">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>版本</th>
                    <th>策略/规则数</th>
                    <th>SHA-256 摘要</th>
                    <th>发布说明</th>
                    <th>发布时间</th>
                    <th>操作</th>
                  </tr>
                </thead>
                <tbody>
                  {releases.map((r) => (
                    <tr key={r.version}>
                      <td className="mono" style={{ fontWeight: 700, color: '#0284c7' }}>v{r.version}</td>
                      <td>{r.policy_count} / {r.rule_count}</td>
                      <td className="mono" style={{ fontSize: 11.5 }}>{r.bundle_sha256.slice(0, 14)}...</td>
                      <td style={{ maxWidth: 220 }}>{r.changelog}</td>
                      <td className="mono" style={{ fontSize: 12 }}>{r.published_at?.replace('T', ' ').slice(0, 19)}</td>
                      <td>
                        <button className="btn btn-secondary btn-sm" onClick={() => handleRollback(r.version)}>
                          <RotateCcw size={12} /> 回滚此版
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* Domestic Compliance Templates Modal */}
      {showTemplates && (
        <div className="modal-backdrop">
          <div className="modal-panel">
            <div className="modal-header">
              <h3 className="card-title">国内合规开箱即用策略包</h3>
              <button className="btn btn-ghost btn-sm" onClick={() => setShowTemplates(false)}><X size={16} /></button>
            </div>
            <div className="modal-body" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              {templates.map((t) => (
                <div key={t.key} className="card" style={{ padding: 14, display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 16 }}>
                  <div>
                    <div style={{ fontWeight: 600, fontSize: 14 }}>{t.name}</div>
                    <div style={{ fontSize: 12.5, color: '#64748b', marginTop: 4 }}>{t.description}</div>
                  </div>
                  <button className="btn btn-primary btn-sm" onClick={() => applyTemplate(t.key)}>
                    一键导入
                  </button>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
