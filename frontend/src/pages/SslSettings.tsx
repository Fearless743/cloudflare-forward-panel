import { useEffect, useState } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import { Radio, Button, Space, message, Spin, Alert } from 'antd'
import { ArrowLeftOutlined, SaveOutlined } from '@ant-design/icons'
import { getSSLSettings, updateSSLSettings } from '../api/client'

const SSL_MODES = [
  { value: 'off', label: '关闭', description: '不加密' },
  { value: 'flexible', label: '灵活 (Flexible)', description: '到 Cloudflare 使用 HTTPS，到源站使用 HTTP' },
  { value: 'full', label: '完全 (Full)', description: '到源站使用 HTTPS（不验证证书）' },
  { value: 'strict', label: '完全-严格 (Full Strict)', description: '到源站使用 HTTPS（验证证书）' },
]

function SslSettings() {
  const { zoneId } = useParams<{ zoneId: string }>()
  const navigate = useNavigate()
  const [loading, setLoading] = useState(false)
  const [saving, setSaving] = useState(false)
  const [currentValue, setCurrentValue] = useState<string>('full')
  const [selectedValue, setSelectedValue] = useState<string>('full')

  const fetchSettings = async () => {
    if (!zoneId) return
    setLoading(true)
    try {
      const res = await getSSLSettings(zoneId)
      setCurrentValue(res.data.result.value)
      setSelectedValue(res.data.result.value)
    } catch (err: unknown) {
      const errorMessage = err instanceof Error ? err.message : '加载失败'
      message.error(errorMessage)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    fetchSettings()
  }, [zoneId])

  const handleSave = async () => {
    if (!zoneId || selectedValue === currentValue) return
    setSaving(true)
    try {
      await updateSSLSettings(zoneId, selectedValue)
      setCurrentValue(selectedValue)
      message.success('SSL 设置已更新')
    } catch (err: unknown) {
      const errorMessage = err instanceof Error ? err.message : '更新失败'
      message.error(errorMessage)
    } finally {
      setSaving(false)
    }
  }

  return (
    <div>
      <div className="page-header">
        <div className="page-actions">
          <Button icon={<ArrowLeftOutlined />} onClick={() => navigate('/zones')}>返回</Button>
          <h1 className="page-title">SSL/TLS</h1>
        </div>
        <Button
          type="primary"
          icon={<SaveOutlined />}
          onClick={handleSave}
          loading={saving}
          disabled={selectedValue === currentValue}
        >
          保存
        </Button>
      </div>

      <Spin spinning={loading}>
        <Radio.Group
          value={selectedValue}
          onChange={(e) => setSelectedValue(e.target.value)}
          style={{ width: '100%' }}
        >
          <Space direction="vertical" style={{ width: '100%' }}>
            {SSL_MODES.map((mode) => (
              <div
                key={mode.value}
                onClick={() => setSelectedValue(mode.value)}
                style={{
                  padding: '16px 24px',
                  border: selectedValue === mode.value ? '1px solid var(--accent)' : '1px solid var(--border)',
                  borderRadius: 12,
                  cursor: 'pointer',
                }}
              >
                <Radio value={mode.value}>
                  <span className="strong-text">{mode.label}</span>
                  <br />
                  <span className="soft-text">{mode.description}</span>
                </Radio>
              </div>
            ))}
          </Space>
        </Radio.Group>

        {currentValue === 'strict' && (
          <Alert message="源站需要有效的 SSL 证书" type="info" showIcon style={{ marginTop: 24 }} />
        )}
      </Spin>
    </div>
  )
}

export default SslSettings
