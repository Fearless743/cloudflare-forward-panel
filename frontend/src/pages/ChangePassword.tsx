import { useState } from 'react'
import { Form, Input, Button, message } from 'antd'
import { LockOutlined } from '@ant-design/icons'
import { useNavigate } from 'react-router-dom'
import { changePassword } from '../api/client'

function ChangePassword() {
  const [loading, setLoading] = useState(false)
  const navigate = useNavigate()

  const onFinish = async (values: { old_password: string; new_password: string; confirm_password: string }) => {
    setLoading(true)
    try {
      const res = await changePassword(values.old_password, values.new_password)
      if (res.data.success) {
        localStorage.setItem('token', res.data.result.token)
        message.success('密码修改成功')
        navigate('/forward-rules')
      }
    } catch (err: unknown) {
      const errorMessage = err instanceof Error ? err.message : '修改失败'
      message.error(errorMessage)
    } finally {
      setLoading(false)
    }
  }

  return (
    <div style={{ minHeight: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center', background: '#fff' }}>
      <div style={{ width: 400 }}>
        <h1 style={{ fontSize: 18, fontWeight: 600, textAlign: 'center', margin: '0 0 32px' }}>修改密码</h1>
        <Form name="change-password" onFinish={onFinish} autoComplete="off" size="large">
          <Form.Item name="old_password" rules={[{ required: true, message: '请输入原密码' }]}>
            <Input.Password prefix={<LockOutlined />} placeholder="原密码" />
          </Form.Item>
          <Form.Item
            name="new_password"
            rules={[
              { required: true, message: '请输入新密码' },
              { min: 6, message: '新密码至少6位' },
            ]}
          >
            <Input.Password prefix={<LockOutlined />} placeholder="新密码（至少6位）" />
          </Form.Item>
          <Form.Item
            name="confirm_password"
            dependencies={['new_password']}
            rules={[
              { required: true, message: '请再次输入新密码' },
              ({ getFieldValue }) => ({
                validator(_, value) {
                  if (!value || getFieldValue('new_password') === value) {
                    return Promise.resolve()
                  }
                  return Promise.reject(new Error('两次输入的密码不一致'))
                },
              }),
            ]}
          >
            <Input.Password prefix={<LockOutlined />} placeholder="确认新密码" />
          </Form.Item>
          <Form.Item>
            <Button type="primary" htmlType="submit" loading={loading} block>
              确认修改
            </Button>
          </Form.Item>
        </Form>
      </div>
    </div>
  )
}

export default ChangePassword
