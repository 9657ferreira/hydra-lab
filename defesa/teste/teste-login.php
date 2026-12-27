<?php
// Página de teste do defesa/login-seguro.php, instalada temporariamente no Docker dvwa
// por scripts/validacao/mitigacao-login.sh e removida no fim. Usa a base de dados da DVWA,
// com tabelas próprias (lab_users e lab_login_falhas) e contas de teste.
// Só aceita pedidos vindos do gateway da rede do laboratório (pedidos feitos na VM).
if (strpos($_SERVER['REMOTE_ADDR'], '172.30.0.') !== 0 && $_SERVER['REMOTE_ADDR'] !== '127.0.0.1') {
    http_response_code(403); exit('proibido');
}
require __DIR__ . '/../config/config.inc.php';
header('Content-Type: text/plain; charset=utf-8');

$db = new PDO("mysql:host={$_DVWA['db_server']};dbname={$_DVWA['db_database']};charset=utf8",
              $_DVWA['db_user'], $_DVWA['db_password'], [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);

// O código em teste usa os nomes users e login_falhas; aqui apontam para tabelas de teste,
// para não alterar a tabela users da DVWA.
$codigo = file_get_contents(__DIR__ . '/login-seguro.php');
$codigo = str_replace(['FROM login_falhas', 'INTO login_falhas', 'UPDATE login_falhas', 'JOIN users'],
                      ['FROM lab_login_falhas', 'INTO lab_login_falhas', 'UPDATE lab_login_falhas', 'JOIN lab_users'],
                      $codigo);
eval('?>' . $codigo);

$acao = isset($_POST['acao']) ? $_POST['acao'] : 'login';
if ($acao === 'preparar') {
    $db->exec('DROP TABLE IF EXISTS lab_users, lab_login_falhas');
    $db->exec('CREATE TABLE lab_users (user VARCHAR(64) PRIMARY KEY, password_hash VARCHAR(255)) ENGINE=InnoDB');
    $db->exec('CREATE TABLE lab_login_falhas (user VARCHAR(64) PRIMARY KEY, failed_login INT NOT NULL DEFAULT 0,
               last_failed DATETIME NULL) ENGINE=InnoDB');
    $ins = $db->prepare('INSERT INTO lab_users VALUES (?, ?)');
    foreach (['teste1', 'teste2', 'teste3'] as $u) {
        $ins->execute([$u, password_hash($_POST['senha'], PASSWORD_DEFAULT)]);
    }
    echo "preparado\n";
} elseif ($acao === 'envelhecer') {      // simula a passagem do tempo de bloqueio
    $db->prepare('UPDATE lab_login_falhas SET last_failed = NOW() - INTERVAL ? MINUTE WHERE user = ?')
       ->execute([(int)$_POST['minutos'], $_POST['username']]);
    echo "envelhecido\n";
} elseif ($acao === 'estado') {
    $st = $db->prepare('SELECT failed_login, last_failed FROM lab_login_falhas WHERE user = ?');
    $st->execute([$_POST['username']]);
    echo json_encode($st->fetch(PDO::FETCH_ASSOC)), "\n";
} elseif ($acao === 'limpar') {
    $db->exec('DROP TABLE IF EXISTS lab_users, lab_login_falhas');
    echo "limpo\n";
} else {
    session_start();
    echo autenticar($db, $_POST['username'], $_POST['password']) ? "ACEITE\n" : "RECUSADO\n";
}
