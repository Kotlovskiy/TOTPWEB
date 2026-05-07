export interface EncryptedData {
    iv: string;
    data: string;
}

export interface GetSecretResponse {
    secret: string;
}

export interface VerifyTOTPRequest {
    totpCode: string;
    userId?: string;
    password: string;
}

export interface VerifyTOTPResponse {
    success: boolean;
    message: string;
}

export interface ApiConfig {
    baseURL: string;
    timeout: number;
}