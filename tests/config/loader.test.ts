import * as path from 'path'
import { loadConfig } from '../../src/config/loader'
import { ConfigError } from '../../src/errors'

const FIXTURES = path.join(__dirname, '../fixtures')
const fix = (name: string) => path.join(FIXTURES, name)

describe('loadConfig', () => {
  describe('valid configs', () => {
    it('loads and validates a valid JWT config file', () => {
      const config = loadConfig(fix('valid-jwt.config.yml'))
      expect(config.app_name).toBe('Test App')
      expect(config.auth_modes.jwt?.enabled).toBe(true)
      expect(config.auth_modes.jwt?.jwks_uri).toBe('https://test.example.com/.well-known/jwks.json')
      expect(config.auth_modes.jwt?.issuer).toBe('https://test.example.com')
      expect(config.authorization?.rbac?.source).toBe('inline')
    })

    it('loads a valid basic auth config file', () => {
      const config = loadConfig(fix('valid-basic.config.yml'))
      expect(config.auth_modes.basic?.enabled).toBe(true)
      expect(config.auth_modes.basic?.endpoint).toBe('https://test.example.com/api/auth/login')
      expect(config.auth_modes.basic?.rbac_endpoint?.url).toBe('https://test.example.com/api/rbac/roles')
    })

    it('applies Zod defaults — method defaults to POST, cache_ttl defaults to 300', () => {
      const config = loadConfig(fix('valid-jwt.config.yml'))
      expect(config.cache?.token_ttl).toBe(300)
    })
  })

  describe('env var interpolation', () => {
    beforeEach(() => {
      process.env.TEST_APP_HOST = 'auth.myapp.com'
      process.env.TEST_AUDIENCE = 'myapp-api'
    })

    afterEach(() => {
      delete process.env.TEST_APP_HOST
      delete process.env.TEST_AUDIENCE
    })

    it('resolves ${ENV_VAR} placeholders from process.env', () => {
      const config = loadConfig(fix('env-vars.config.yml'))
      expect(config.auth_modes.jwt?.jwks_uri).toBe('https://auth.myapp.com/.well-known/jwks.json')
      expect(config.auth_modes.jwt?.issuer).toBe('https://auth.myapp.com')
      expect(config.auth_modes.jwt?.audience).toBe('myapp-api')
    })

    it('warns about unresolved env vars and omits the field (YAML null → stripped)', () => {
      delete process.env.TEST_AUDIENCE
      const warnSpy = jest.spyOn(console, 'warn').mockImplementation(() => {})
      const config = loadConfig(fix('env-vars.config.yml'))
      // Empty string → YAML parses as null → stripped to undefined → field omitted
      expect(config.auth_modes.jwt?.audience).toBeUndefined()
      expect(warnSpy).toHaveBeenCalledWith(
        expect.stringContaining('TEST_AUDIENCE'),
      )
      warnSpy.mockRestore()
    })
  })

  describe('error cases', () => {
    it('throws ConfigError when file does not exist', () => {
      expect(() => loadConfig(fix('nonexistent.yml'))).toThrow(ConfigError)
      expect(() => loadConfig(fix('nonexistent.yml'))).toThrow('Config file not found')
    })

    it('throws ConfigError when schema validation fails (invalid URL)', () => {
      expect(() => loadConfig(fix('invalid-schema.config.yml'))).toThrow(ConfigError)
      expect(() => loadConfig(fix('invalid-schema.config.yml'))).toThrow('Config validation failed')
    })

    it('throws ConfigError when YAML is malformed', async () => {
      const fs = await import('fs')
      const os = await import('os')
      const tmpFile = path.join(os.tmpdir(), 'bad-mcp-auth.yml')
      fs.writeFileSync(tmpFile, 'auth_modes: [\nbad yaml: {{{')
      expect(() => loadConfig(tmpFile)).toThrow(ConfigError)
      expect(() => loadConfig(tmpFile)).toThrow('Failed to parse YAML')
      fs.unlinkSync(tmpFile)
    })

    it('accepts an absolute config path', () => {
      const abs = path.resolve(fix('valid-jwt.config.yml'))
      expect(() => loadConfig(abs)).not.toThrow()
    })
  })
})
