import React, { useEffect, useState } from 'react';
import { RefreshCw, CheckCircle, X } from 'lucide-react';
import { apiRequest } from '../api/client';
import type { Incident } from '../types';
import { ActionBadge, ChannelTag, SeverityBadge, StatusBadge } from '../components/Badges';

interface Props {
  refreshSignal: number;
  onToast: (msg: string) => void;
}

export const IncidentsPage: React.FC<Props> = ({ refreshSignal, onToast }) => {
  const [items, setItems] = useState<Incident[]>([]);
  const [severity, setSeverity] = useState('ALL');
  const [action, setAction] = useState('ALL');
  const [status, setStatus] = useState('ALL');
  const [search, setSearch] = useState('');

  const [selected, setSelected] = useState<Incident | null>(null);
  const [handleStatus, setHandleStatus] = useState('CONFIRMED');
  const [handleNote, setHandleNote] = useState('');
  const [whitelistKw, setWhitelistKw] = useState('');

  const load = async () => {
    const params = new URLSearchParams();
    if (severity !== 'ALL') params.set('severity', severity);
    if (action !== 'ALL') params.set('action', action);
    if (status !== 'ALL') params.set('status', status);
    if (search.trim()) params.set('search', search.trim());
    const res = await apiRequest<{ items: Incident[] }>(`/api/v1/incidents?${params.toString()}`);
    setItems(res.items);
  };

  useEffect(() => {
    load();
  }, [severity, action, status, refreshSignal]);

  const submitHandle = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selected) return;
    const res = await apiRequest<{ policy_whitelist_updated: boolean }>(
      `/api/v1/incidents/${selected.id}/handle`,
      {
        method: 'PUT',
        body: JSON.stringify({
          status: handleStatus,
          handler_note: handleNote,
          add_whitelist_keyword: handleStatus === 'FALSE_POSITIVE' && whitelistKw.trim() ? whitelistKw.trim() : null,
        }),
      },
    );
    onToast(
      res.policy_whitelist_updated
        ? '事件已处置，并已将例外关键词加入关联策略白名单（请在策略中心发布生效）'
        : '安全事件处置状态已更新',
    );
    setSelected(null);
    await load();
  };

  return (
    <div>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 16 }}>
        <div>
          <h2 style={{ margin: 0, fontSize: 18, fontWeight: 700 }}>安全事件审计与脱敏取证</h2>
          <div style={{ fontSize: 12.5, color: '#64748b', marginTop: 2 }}>
            所有终端上报的命中片段均已在端侧完成自动打码脱敏，杜绝审计后台二次泄密
          </div>
        </div>
        <button className="btn btn-secondary btn-sm" onClick={load}>
          <RefreshCw size={14} /> 刷新事件
        </button>
      </div>

      {/* Filters */}
      <div className="card" style={{ padding: 14, marginBottom: 16, display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center' }}>
        <input
          className="input"
          style={{ maxWidth: 260 }}
          placeholder="搜索主机名 / 策略 / 载体 / 账号..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && load()}
        />
        <select className="select" style={{ width: 135 }} value={severity} onChange={(e) => setSeverity(e.target.value)}>
          <option value="ALL">全部风险等级</option>
          <option value="CRITICAL">极高危</option>
          <option value="HIGH">高危</option>
          <option value="MEDIUM">中危</option>
          <option value="LOW">低危</option>
        </select>
        <select className="select" style={{ width: 145 }} value={action} onChange={(e) => setAction(e.target.value)}>
          <option value="ALL">全部处置动作</option>
          <option value="BLOCK">BLOCK 强阻断</option>
          <option value="QUARANTINE">QUARANTINE 隔离</option>
          <option value="MASK">MASK 自动脱敏</option>
          <option value="WARN">WARN 警示</option>
          <option value="AUDIT">AUDIT 审计</option>
        </select>
        <select className="select" style={{ width: 135 }} value={status} onChange={(e) => setStatus(e.target.value)}>
          <option value="ALL">全部处置状态</option>
          <option value="OPEN">待处置</option>
          <option value="CONFIRMED">已确认违规</option>
          <option value="FALSE_POSITIVE">已标误报</option>
          <option value="APPROVED">核准放行</option>
        </select>
        <button className="btn btn-primary btn-sm" onClick={load}>筛选</button>
      </div>

      <div className="card">
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>发生时间</th>
                <th>终端 / 用户 / 部门</th>
                <th>通道与载体</th>
                <th>命中策略与敏感实体</th>
                <th>动作 / 风险</th>
                <th>脱敏证据片段</th>
                <th>状态</th>
                <th style={{ textAlign: 'right' }}>处置</th>
              </tr>
            </thead>
            <tbody>
              {items.map((inc) => (
                <tr key={inc.id}>
                  <td className="mono tabular" style={{ fontSize: 12, whiteSpace: 'nowrap' }}>
                    {inc.occurred_at?.replace('T', ' ').slice(0, 19)}
                  </td>
                  <td>
                    <div style={{ fontWeight: 600 }}>{inc.agent_hostname}</div>
                    <div style={{ fontSize: 11.5, color: '#64748b' }}>
                      {inc.user_account} · {inc.department}
                    </div>
                  </td>
                  <td style={{ maxWidth: 190 }}>
                    <ChannelTag channel={inc.channel} />
                    <div style={{ fontSize: 12, color: '#334155', marginTop: 4, wordBreak: 'break-all' }}>
                      {inc.target_summary}
                    </div>
                  </td>
                  <td style={{ maxWidth: 230 }}>
                    <div style={{ fontWeight: 600, fontSize: 13 }}>{inc.policy_name}</div>
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4, marginTop: 4 }}>
                      {(inc.matched_entities || []).map((ent, idx) => (
                        <span key={idx} className="badge badge-info" style={{ fontSize: 11 }}>
                          {ent.entity_name} ×{ent.count}
                        </span>
                      ))}
                    </div>
                  </td>
                  <td>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 4, alignItems: 'flex-start' }}>
                      <ActionBadge action={inc.action_taken} />
                      <SeverityBadge severity={inc.severity} />
                    </div>
                  </td>
                  <td style={{ maxWidth: 280 }}>
                    <div className="evidence-box">{inc.masked_evidence || '—'}</div>
                  </td>
                  <td><StatusBadge status={inc.status} /></td>
                  <td style={{ textAlign: 'right' }}>
                    <button
                      className="btn btn-secondary btn-sm"
                      onClick={() => {
                        setSelected(inc);
                        setHandleStatus(inc.status === 'OPEN' ? 'CONFIRMED' : inc.status);
                        setHandleNote(inc.handler_note || '');
                        setWhitelistKw('');
                      }}
                    >
                      <CheckCircle size={13} /> 处置
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Incident Handle Modal */}
      {selected && (
        <div className="modal-backdrop">
          <div className="modal-panel">
            <div className="modal-header">
              <h3 className="card-title">事件核查与处置 ({selected.id})</h3>
              <button className="btn btn-ghost btn-sm" onClick={() => setSelected(null)}><X size={16} /></button>
            </div>
            <form onSubmit={submitHandle}>
              <div className="modal-body">
                <div style={{ marginBottom: 14, fontSize: 13 }}>
                  <div><strong>终端与账号：</strong>{selected.agent_hostname} ({selected.user_account} / {selected.department})</div>
                  <div style={{ marginTop: 4 }}><strong>触发策略：</strong>{selected.policy_name} (v{selected.policy_version})</div>
                  <div style={{ marginTop: 4 }}><strong>判定说明：</strong>{selected.reason}</div>
                </div>
                <div className="form-group">
                  <label className="form-label">脱敏取证上下文</label>
                  <div className="evidence-box">{selected.masked_evidence}</div>
                </div>
                <div className="form-group">
                  <label className="form-label">处置结论</label>
                  <select className="select" value={handleStatus} onChange={(e) => setHandleStatus(e.target.value)}>
                    <option value="CONFIRMED">确认违规（留档追责）</option>
                    <option value="APPROVED">业务核准放行</option>
                    <option value="FALSE_POSITIVE">标记为误报</option>
                    <option value="INVESTIGATING">转入深度调查</option>
                  </select>
                </div>
                {handleStatus === 'FALSE_POSITIVE' && (
                  <div className="form-group">
                    <label className="form-label">一键加入策略例外白名单关键词（可选）</label>
                    <input
                      className="input"
                      value={whitelistKw}
                      onChange={(e) => setWhitelistKw(e.target.value)}
                      placeholder="例如：测试订单前缀、内部公开模板字样"
                    />
                  </div>
                )}
                <div className="form-group">
                  <label className="form-label">处置备注</label>
                  <textarea
                    className="textarea"
                    value={handleNote}
                    onChange={(e) => setHandleNote(e.target.value)}
                    placeholder="填写核查结论或通知整改记录..."
                  />
                </div>
              </div>
              <div className="modal-footer">
                <button type="button" className="btn btn-secondary" onClick={() => setSelected(null)}>取消</button>
                <button type="submit" className="btn btn-primary">提交处置结论</button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
