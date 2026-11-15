# Security policy

## Reporting a problem

If you find a security problem in this project, please open an issue on this repository and describe it
without posting working exploit details or any secrets. I will read it and reply when I can. This is a
personal project, so there is no guaranteed response time.

## Scope

I only support the latest commit on `main`. This is an educational project. The SQL injection module
contains two **deliberately vulnerable** functions (`login_vulnerable`, `search_vulnerable`) that run against
a throwaway in-memory database. They are demonstrations, are marked in the code, and are not reportable.

Reports about the other code are welcome, in particular anything that lets log input, a stored hash or a
username cause code execution, a crash, a hang or excessive memory use.

## Intended use

I wrote these tools for learning and for defending systems you own or are authorised to protect.
