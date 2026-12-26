<?php
// Correção proposta para o formulário vulnerável dos cenários 1 a 3.
// Exemplo didático (não aplicado à DVWA): bloqueio temporário da conta,
// atraso progressivo, mensagem genérica e consulta preparada.
// Tabela esperada: users(user, password_hash, failed_login INT, last_failed DATETIME)

const MAX_FALHAS   = 5;     // falhas permitidas antes do bloqueio
const BLOQUEIO_MIN = 15;    // minutos de bloqueio após MAX_FALHAS

function autenticar(PDO $db, string $user, string $pass): bool {
    $st = $db->prepare('SELECT password_hash, failed_login, last_failed FROM users WHERE user = ?');
    $st->execute([$user]);
    $row = $st->fetch(PDO::FETCH_ASSOC);

    // Conta inexistente: o mesmo tratamento e o mesmo tempo que uma falha,
    // para não revelar que utilizadores existem.
    if (!$row) {
        password_verify($pass, password_hash('conta-inexistente', PASSWORD_DEFAULT));
        return false;
    }

    // Conta bloqueada: recusa sem verificar a palavra-passe.
    $bloqueada = $row['failed_login'] >= MAX_FALHAS
        && strtotime($row['last_failed']) > time() - BLOQUEIO_MIN * 60;
    if ($bloqueada) {
        return false;
    }

    if (password_verify($pass, $row['password_hash'])) {
        $db->prepare('UPDATE users SET failed_login = 0 WHERE user = ?')->execute([$user]);
        session_regenerate_id(true);   // nova sessão após login
        return true;
    }

    // Falha: incrementa o contador e atrasa a resposta (1 s, 2 s, 4 s, ... até 8 s).
    $db->prepare('UPDATE users SET failed_login = failed_login + 1, last_failed = NOW() WHERE user = ?')
       ->execute([$user]);
    sleep(min(8, 2 ** $row['failed_login']));
    return false;
}

// Na página: a mesma mensagem para qualquer falha, e registo para o SIEM.
// if (!autenticar($db, $_POST['username'], $_POST['password'])) {
//     error_log("login falhado user={$_POST['username']} ip={$_SERVER['REMOTE_ADDR']}");
//     echo 'Utilizador ou palavra-passe incorretos.';
// }
