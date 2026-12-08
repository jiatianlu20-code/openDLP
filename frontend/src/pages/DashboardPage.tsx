import React, { useEffect, useState } from 'react';
import {
  Activity,
  Laptop,
  ShieldAlert,
  CheckCircle2,
  RefreshCw,
} from 'lucide-react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
} from 'recharts';
import { apiRequest } from '../api/client';
import type { DashboardOverview } from '../types';
import { ActionBadge, ChannelTag, SeverityBadge } from '../components/Badges';

interface Props {
  refreshSignal: number;
  onNavigate: (tab: string) => void;
}

export const DashboardPage: React.FC<Props> = ({ refreshSignal, onNavigate }) => {
  const [data, setData] = useState<DashboardOverview | null>(null);
  const [loading, setLoading] = useState(true);

  const load = async () => {
    setLoading(true);
    try {
      const res = await apiRequest<DashboardOverview>('/api/v1/dashboard/overview?days=7');
      setData(res);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [refreshSignal]);

  if (!data) {
    return <div style={{ padding: 40, color: '#64748b' }}>正在加载安全态势数据...</div>;
  }

  const { kpis } = data;

  return (
    <div>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 18 }}>
        <div>
          <h2 style={{ margin: 0, fontSize: 18, fontWeight: 700 }}>安全态势总览</h2>
          <div style={{ fontSize: 12.5, color: '#64748b', marginTop: 2 }}>
            实时监控终端在线状态、策略包 v{kpis.latest_policy_version} 同步对齐情况与敏感外发拦截趋势
          </div>
        </div>
        <button className="btn btn-secondary btn-sm" onClick={load} disabled={loading}>
          <RefreshCw size={14} /> 刷新数据
        </button>
      </div>

      {/* KPI Row */}
      <div className="kpi-grid">
        <div className="kpi-card" style={{ cursor: 'pointer' }} onClick={() => onNavigate('agents')}>
          <div className="kpi-label">
            <span>纳管终端 / 实时在线</span>
            <Laptop size={16} color="#0284c7" />
          </div>
          <div className="kpi-value tabular">
            {kpis.online_agents} <span style={{ fontSize: 15, fontWeight: 500, color: '#64748b' }}>/ {kpis.total_agents} 台</span>
          </div>
          <div className="kpi-sub">支持 Windows / macOS / Linux / 信创终端</div>
        </div>

        <div className="kpi-card" style={{ cursor: 'pointer' }} onClick={() => onNavigate('policies')}>
          <div className="kpi-label">
            <span>策略同步一致率 (v{kpis.latest_policy_version})</span>
            <CheckCircle2 size={16} color="#059669" />
          </div>
          <div className="kpi-value tabular" style={{ color: kpis.sync_rate >= 100 ? '#059669' : '#d97706' }}>
            {kpis.sync_rate}%
          </div>
          <div className="kpi-sub">
            生效策略 {kpis.enabled_policies} 条 · 启用敏感规则 {kpis.enabled_rules} 类
          </div>
        </div>

        <div className="kpi-card" style={{ cursor: 'pointer' }} onClick={() => onNavigate('incidents')}>
          <div className="kpi-label">
            <span>累计强拦截 / 自动脱敏</span>
            <ShieldAlert size={16} color="#dc2626" />
          </div>
          <div className="kpi-value tabular">
            {kpis.blocked_total} <span style={{ fontSize: 15, fontWeight: 500, color: '#d97706' }}>/ {kpis.masked_total} 次</span>
          </div>
          <div className="kpi-sub">总审计事件 {kpis.total_incidents} 起</div>
        </div>

        <div className="kpi-card" style={{ cursor: 'pointer' }} onClick={() => onNavigate('incidents')}>
          <div className="kpi-label">
            <span>待处置高危事件</span>
            <Activity size={16} color="#ea580c" />
          </div>
          <div className="kpi-value tabular" style={{ color: kpis.open_high_risk > 0 ? '#dc2626' : '#0f172a' }}>
            {kpis.open_high_risk}
          </div>
          <div className="kpi-sub">建议在事件取证页及时确认或加白</div>
        </div>
      </div>

      {/* Charts */}
      <div className="grid-2-1" style={{ marginBottom: 20 }}>
        <div className="card">
          <div className="card-header">
            <h3 className="card-title">近 7 日终端外发拦截与脱敏趋势</h3>
            <span style={{ fontSize: 12, color: '#64748b' }}>按处置动作统计</span>
          </div>
          <div className="card-body" style={{ height: 260 }}>
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.trend} barSize={20}>
                <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" vertical={false} />
                <XAxis dataKey="date" tick={{ fontSize: 12, fill: '#64748b' }} />
                <YAxis allowDecimals={false} tick={{ fontSize: 12, fill: '#64748b' }} />
                <Tooltip />
                <Bar dataKey="blocked" name="阻断/隔离" stackId="a" fill="#dc2626" radius={[0, 0, 0, 0]} />
                <Bar dataKey="masked" name="自动脱敏" stackId="a" fill="#d97706" />
                <Bar dataKey="warn_audit" name="警示/审计" stackId="a" fill="#0284c7" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="card">
          <div className="card-header">
            <h3 className="card-title">高频外泄敏感数据类型 Top 8</h3>
          </div>
          <div className="card-body">
            {data.top_entities.length === 0 ? (
              <div style={{ color: '#94a3b8', padding: '24px 0', textAlign: 'center' }}>暂无命中数据</div>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 11 }}>
                {data.top_entities.map((item) => {
                  const maxVal = data.top_entities[0]?.count || 1;
                  const pct = Math.max(8, Math.round((item.count / maxVal) * 100));
                  return (
                    <div key={item.name}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12.5, marginBottom: 4 }}>
                        <span style={{ fontWeight: 500, color: '#1e293b' }}>{item.name}</span>
                        <span className="tabular" style={{ fontWeight: 600, color: '#0284c7' }}>{item.count} 条</span>
                      </div>
                      <div style={{ height: 7, background: '#f1f5f9', borderRadius: 4, overflow: 'hidden' }}>
                        <div style={{ width: `${pct}%`, height: '100%', background: '#0284c7', borderRadius: 4 }} />
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Recent Live Incidents */}
      <div className="card">
        <div className="card-header">
          <h3 className="card-title">最新终端实时拦截动态（脱敏取证）</h3>
          <button className="btn btn-ghost btn-sm" onClick={() => onNavigate('incidents')}>
            查看全部事件 →
          </button>
        </div>
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>时间</th>
                <th>终端 / 部门</th>
                <th>外发通道</th>
                <th>命中策略</th>
                <th>动作</th>
                <th>风险</th>
                <th>脱敏证据摘要</th>
              </tr>
            </thead>
            <tbody>
              {data.recent_incidents.map((inc) => (
                <tr key={inc.id}>
                  <td className="mono tabular" style={{ fontSize: 12, whiteSpace: 'nowrap' }}>
                    {inc.occurred_at?.replace('T', ' ').slice(0, 19)}
                  </td>
                  <td>
                    <div style={{ fontWeight: 600 }}>{inc.agent_hostname}</div>
                    <div style={{ fontSize: 11.5, color: '#64748b' }}>{inc.department}</div>
                  </td>
                  <td><ChannelTag channel={inc.channel} /></td>
                  <td style={{ maxWidth: 240, fontWeight: 500 }}>{inc.policy_name}</td>
                  <td><ActionBadge action={inc.action_taken} /></td>
                  <td><SeverityBadge severity={inc.severity} /></td>
                  <td style={{ maxWidth: 320 }}>
                    <div className="evidence-box">{inc.masked_evidence || inc.target_summary}</div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
