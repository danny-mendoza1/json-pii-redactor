import { describe, it, expect } from 'vitest';
import { redactPayload } from './sanitizer';

describe('redactPayload (Mutable, Security-First)', () => {
    describe('Basic Functionality', () => {
        it('should redact simple object properties in-place', () => {
            const data = { email: 'test@example.com', name: 'John' };
            redactPayload(data, new Set(['email']));
            
            expect(data).toEqual({ email: '[REDACTED]', name: 'John' });
        });

        it('should redact multiple keys', () => {
            const data = { 
                email: 'test@example.com', 
                ssn: '123-45-6789',
                name: 'John' 
            };
            redactPayload(data, new Set(['email', 'ssn']));
            
            expect(data).toEqual({ 
                email: '[REDACTED]', 
                ssn: '[REDACTED]',
                name: 'John' 
            });
        });

        it('should handle nested objects', () => {
            const data = {
                user: {
                    email: 'test@example.com',
                    profile: {
                        ssn: '123-45-6789',
                        name: 'John'
                    }
                }
            };
            redactPayload(data, new Set(['email', 'ssn']));
            
            expect(data).toEqual({
                user: {
                    email: '[REDACTED]',
                    profile: {
                        ssn: '[REDACTED]',
                        name: 'John'
                    }
                }
            });
        });

        it('should handle arrays of objects', () => {
            const data = {
                users: [
                    { email: 'user1@example.com', name: 'Alice' },
                    { email: 'user2@example.com', name: 'Bob' }
                ]
            };
            redactPayload(data, new Set(['email']));
            
            expect(data).toEqual({
                users: [
                    { email: '[REDACTED]', name: 'Alice' },
                    { email: '[REDACTED]', name: 'Bob' }
                ]
            });
        });

        it('should handle arrays of primitives', () => {
            const data = {
                tags: ['tag1', 'tag2', 'tag3'],
                numbers: [1, 2, 3]
            };
            redactPayload(data, new Set(['email']));
            
            // Primitives unchanged
            expect(data).toEqual({
                tags: ['tag1', 'tag2', 'tag3'],
                numbers: [1, 2, 3]
            });
        });
    });

    describe('Mutation Behavior', () => {
        it('should mutate original object (security requirement)', () => {
            const data = { 
                email: 'test@example.com',
                nested: { ssn: '123-45-6789' }
            };
            
            redactPayload(data, new Set(['email', 'ssn']));
            
            // Verify mutation happened
            expect(data.email).toBe('[REDACTED]');
            expect(data.nested.ssn).toBe('[REDACTED]');
        });

        it('should destroy sensitive data immediately', () => {
            const sensitiveData = { 
                creditCard: '4111-1111-1111-1111',
                cvv: '123'
            };
            
            redactPayload(sensitiveData, new Set(['creditCard', 'cvv']));
            
            // Sensitive data should be destroyed, not preserved
            expect(sensitiveData.creditCard).toBe('[REDACTED]');
            expect(sensitiveData.cvv).toBe('[REDACTED]');
        });
    });

    describe('Edge Cases', () => {
        it('should handle null values', () => {
            const data = { email: null, name: 'John' };
            redactPayload(data, new Set(['email']));
            
            expect(data).toEqual({ email: '[REDACTED]', name: 'John' });
        });

        it('should handle empty objects', () => {
            const data = {};
            redactPayload(data, new Set(['email']));
            
            expect(data).toEqual({});
        });

        it('should handle empty arrays', () => {
            const data = { items: [] };
            redactPayload(data, new Set(['email']));
            
            expect(data).toEqual({ items: [] });
        });

        it('should handle primitives at root level', () => {
            // Primitives can't be mutated, so function should handle gracefully
            const string = 'test';
            const number = 123;
            const bool = true;
            const nullValue = null;
            
            expect(() => redactPayload(string, new Set(['email']))).not.toThrow();
            expect(() => redactPayload(number, new Set(['email']))).not.toThrow();
            expect(() => redactPayload(bool, new Set(['email']))).not.toThrow();
            expect(() => redactPayload(nullValue, new Set(['email']))).not.toThrow();
        });

        it('should handle mixed nested structures', () => {
            const data: any = {
                users: [
                    { email: 'test@example.com' },
                    null,
                    'string',
                    123,
                    { nested: { ssn: '123-45-6789' } }
                ]
            };
            redactPayload(data, new Set(['email', 'ssn']));
            
            expect(data.users[0].email).toBe('[REDACTED]');
            expect(data.users[1]).toBe(null);
            expect(data.users[2]).toBe('string');
            expect(data.users[3]).toBe(123);
            expect(data.users[4].nested.ssn).toBe('[REDACTED]');
        });
    });

    describe('Configuration Options', () => {
        it('should use custom redaction placeholder', () => {
            const data = { email: 'test@example.com', name: 'John' };
            redactPayload(data, new Set(['email']), { redactionPlaceholder: '***' });
            
            expect(data).toEqual({ email: '***', name: 'John' });
        });

        it('should handle empty placeholder', () => {
            const data = { email: 'test@example.com', name: 'John' };
            redactPayload(data, new Set(['email']), { redactionPlaceholder: '' });
            
            expect(data).toEqual({ email: '', name: 'John' });
        });

        it('should use custom placeholder for deeply nested keys', () => {
            const data = {
                level1: {
                    level2: {
                        sensitiveData: 'secret123'
                    }
                }
            };
            redactPayload(data, new Set(['sensitiveData']), { 
                redactionPlaceholder: '[HIDDEN]' 
            });
            
            expect(data.level1.level2.sensitiveData).toBe('[HIDDEN]');
        });
    });

    describe('Production Use Cases', () => {
        it('should handle realistic API payload', () => {
            const payload = {
                id: '12345',
                username: 'johndoe',
                email: 'john@example.com',
                profile: {
                    firstName: 'John',
                    lastName: 'Doe',
                    ssn: '123-45-6789',
                    address: {
                        street: '123 Main St',
                        city: 'Springfield',
                        zipCode: '12345'
                    },
                    phoneNumbers: [
                        { type: 'home', number: '555-1234' },
                        { type: 'mobile', number: '555-5678' }
                    ]
                },
                paymentMethods: [
                    { 
                        type: 'credit_card',
                        cardNumber: '1234-5678-9012-3456',
                        cvv: '123'
                    }
                ]
            };
            
            const sensitiveKeys = new Set([
                'email', 'ssn', 'number', 'cardNumber', 'cvv', 'zipCode'
            ]);
            
            redactPayload(payload, sensitiveKeys);
            
            // Sensitive data redacted
            expect(payload.email).toBe('[REDACTED]');
            expect(payload.profile.ssn).toBe('[REDACTED]');
            expect(payload.profile.address.zipCode).toBe('[REDACTED]');
            expect(payload.profile.phoneNumbers[0].number).toBe('[REDACTED]');
            expect(payload.paymentMethods[0].cardNumber).toBe('[REDACTED]');
            expect(payload.paymentMethods[0].cvv).toBe('[REDACTED]');
            
            // Non-sensitive data preserved
            expect(payload.username).toBe('johndoe');
            expect(payload.profile.firstName).toBe('John');
            expect(payload.profile.address.city).toBe('Springfield');
        });

        it('should handle client payload for lower environment', () => {
            const clientPayload = {
                requestId: 'req-123',
                timestamp: 1706797200000,
                data: {
                    users: [
                        { id: 1, email: 'user1@example.com', active: true },
                        { id: 2, email: 'user2@example.com', active: false }
                    ],
                    metadata: {
                        count: 2,
                        hasMore: false,
                        apiKey: 'sk_live_12345',
                        sessionToken: 'token_abc123'
                    }
                },
                errors: null
            };
            
            const sensitiveKeys = new Set([
                'email', 'apiKey', 'sessionToken', 'password', 'token'
            ]);
            
            redactPayload(clientPayload, sensitiveKeys);
            
            // Sensitive data destroyed
            expect(clientPayload.data.users[0].email).toBe('[REDACTED]');
            expect(clientPayload.data.users[1].email).toBe('[REDACTED]');
            expect(clientPayload.data.metadata.apiKey).toBe('[REDACTED]');
            expect(clientPayload.data.metadata.sessionToken).toBe('[REDACTED]');
            
            // Structure and non-sensitive data intact
            expect(clientPayload.requestId).toBe('req-123');
            expect(clientPayload.timestamp).toBe(1706797200000);
            expect(clientPayload.data.users[0].id).toBe(1);
            expect(clientPayload.data.metadata.count).toBe(2);
        });
    });

    describe('Performance Characteristics', () => {
        it('should handle large arrays efficiently', () => {
            const largeArray = Array.from({ length: 1000 }, (_, i) => ({
                id: i,
                email: `user${i}@example.com`,
                name: `User ${i}`
            }));

            const data = { users: largeArray };
            const startTime = performance.now();
            redactPayload(data, new Set(['email']));
            const endTime = performance.now();

            // Should complete in reasonable time (< 100ms for 1000 items)
            expect(endTime - startTime).toBeLessThan(100);
            expect(data.users[0].email).toBe('[REDACTED]');
            expect(data.users[999].email).toBe('[REDACTED]');
        });

        it('should handle deep nesting within limits', () => {
            let deep: any = { value: 'leaf' };
            
            // Create 50 levels deep
            for (let i = 0; i < 50; i++) {
                deep = { level: i, nested: deep };
            }

            const startTime = performance.now();
            redactPayload(deep, new Set(['value']));
            const endTime = performance.now();

            expect(endTime - startTime).toBeLessThan(50);
            
            // Navigate to leaf and verify redaction
            let current: any = deep;
            for (let i = 0; i < 50; i++) {
                current = current.nested;
            }
            expect(current.value).toBe('[REDACTED]');
        });
    });
});
