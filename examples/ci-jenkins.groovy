pipeline {
  agent any
  stages {
    stage('MigrationGuard') {
      steps { sh 'pip install -e . pytest && pytest -q' }
    }
  }
}
