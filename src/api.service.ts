import { GetSecretResponse, VerifyTOTPRequest, VerifyTOTPResponse, ApiConfig } from "./types.js";

export class ApiService {
    private static config: ApiConfig = {
        baseURL: 'https://your-api.com/v1',
        timeout: 10000
    };
    
    static setBaseURL(url: string): void {
        this.config.baseURL = url;
    }
    
    static async fetchSecret(userId: string): Promise<string> {
        try {
            if (!userId) {
                throw new Error('userId обязателен для получения секрета');
            }
            
            const url = new URL(`${this.config.baseURL}/totp/secret`);
            url.searchParams.append('userId', userId);
            
            const controller = new AbortController();
            const timeoutId = setTimeout(() => controller.abort(), this.config.timeout);
            
            const response = await fetch(url.toString(), {
                method: 'GET',
                headers: {
                    'Content-Type': 'application/json',
                    'Accept': 'application/json'
                },
                signal: controller.signal
            });
            
            clearTimeout(timeoutId);
            
            if (!response.ok) {
                throw new Error(`HTTP ${response.status}: ${response.statusText}`);
            }
            
            const data: GetSecretResponse = await response.json();
            
            if (!data.secret) {
                throw new Error('Сервер не вернул секрет');
            }
            
            return data.secret;
            
        } catch (error) {
            if (error instanceof Error && error.name === 'AbortError') {
                throw new Error('Timeout: сервер не отвечает');
            }
            throw error;
        }
    }
    
    static async verifyTOTP(totpCode: string, userId: string, password: string): Promise<boolean> {
        try {
            const body: VerifyTOTPRequest = {
                totpCode,
                userId,
                password
            };
            
            const controller = new AbortController();
            const timeoutId = setTimeout(() => controller.abort(), this.config.timeout);
            
            const response = await fetch(`${this.config.baseURL}/totp/verify`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'Accept': 'application/json'
                },
                body: JSON.stringify(body),
                signal: controller.signal
            });
            
            clearTimeout(timeoutId);
            
            if (!response.ok) {
                throw new Error(`HTTP ${response.status}: ${response.statusText}`);
            }
            
            const data: VerifyTOTPResponse = await response.json();
            return data.success;
            
        } catch (error) {
            if (error instanceof Error && error.name === 'AbortError') {
                throw new Error('Timeout: сервер не отвечает');
            }
            throw error;
        }
    }
    
    static async checkSecretStatus(userId: string): Promise<{ exists: boolean; createdAt?: string }> {
        try {
            if (!userId) {
                return { exists: false };
            }
            
            const url = new URL(`${this.config.baseURL}/totp/status`);
            url.searchParams.append('userId', userId);
            
            const controller = new AbortController();
            const timeoutId = setTimeout(() => controller.abort(), this.config.timeout);
            
            const response = await fetch(url.toString(), {
                method: 'GET',
                headers: {
                    'Content-Type': 'application/json'
                },
                signal: controller.signal
            });
            
            clearTimeout(timeoutId);
            
            if (!response.ok) {
                throw new Error(`HTTP ${response.status}`);
            }
            
            return await response.json();
            
        } catch (error) {
            console.warn('Ошибка проверки статуса:', error);
            return { exists: false };
        }
    }
}