import { EncryptedData } from "./types";

export class CryptoService {
    private static readonly ALGO = 'AES-GCM';
    private static readonly SALT = new TextEncoder().encode('totp-secret-salt-v1');

    static async encrypt(text: string, password: string): Promise<string> {
        const encoder = new TextEncoder();

        const keyMaterial = await crypto.subtle.importKey(
            'raw',
            encoder.encode(password),
            'PBKDF2',
            false,
            ['deriveKey']
        );

        const key = await crypto.subtle.deriveKey(
            {
                name: 'PBKDF2',
                salt: this.SALT,
                iterations: 100000,
                hash: 'SHA-256'
            },
            keyMaterial,
            { name: this.ALGO, length: 256 },
            false,
            ['encrypt', 'decrypt']
        );

        const iv = crypto.getRandomValues(new Uint8Array(12));
        const encrypted = await crypto.subtle.encrypt(
            { name: this.ALGO, iv },
            key,
            encoder.encode(text)
        );

        const result: EncryptedData = {
            iv: btoa(String.fromCharCode(...iv)),
            data: btoa(String.fromCharCode(...new Uint8Array(encrypted)))
        };

        return JSON.stringify(result);
    }

    static async decrypt(encryptedJson: string, password: string): Promise<string> {
        try {
            const decoder = new TextDecoder();
            const encrypted: EncryptedData = JSON.parse(encryptedJson);

            const keyMaterial = await crypto.subtle.importKey(
                'raw',
                new TextEncoder().encode(password),
                'PBKDF2',
                false,
                ['deriveKey']
            );

            const key = await crypto.subtle.deriveKey(
                {
                    name: 'PBKDF2',
                    salt: this.SALT,
                    iterations: 100000,
                    hash: 'SHA-256'
                },
                keyMaterial,
                { name: this.ALGO, length: 256 },
                false,
                ['encrypt', 'decrypt']
            );

            const iv = Uint8Array.from(atob(encrypted.iv), c => c.charCodeAt(0));
            const data = Uint8Array.from(atob(encrypted.data), c => c.charCodeAt(0));

            const decrypted = await crypto.subtle.decrypt(
                { name: this.ALGO, iv },
                key,
                data
            );

            return decoder.decode(decrypted);
        } catch (error) {
            const err = error instanceof Error ? error : new Error(String(error));
            if (err.message.includes('bad record mac') || err.message.includes('decrypt')) {
                throw new Error('Неверный пароль');
            }
            throw new Error(`Ошибка расшифровки: ${err.message}`);
        }
    }
}