// In-memory user store. Plain passwords — lab only, never do this in prod.
export interface User {
  username: string;
  password: string;
  role: "user" | "admin";
}

export const users: User[] = [
  { username: "alice", password: "password123", role: "user" },
  { username: "admin", password: "hunter2", role: "admin" },
];

export function findUser(username: string, password: string): User | undefined {
  return users.find((u) => u.username === username && u.password === password);
}
